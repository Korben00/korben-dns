#!/usr/bin/env python3
"""Exercise the staged engine on high ports, without changing system DNS."""
import argparse
import base64
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time

p=argparse.ArgumentParser();p.add_argument('--engine',type=Path,required=True);p.add_argument('--state',type=Path,required=True);p.add_argument('--port',type=int,required=True);p.add_argument('--doh-port',type=int,required=True);a=p.parse_args()
assert a.port>1023 and a.doh_port>1023
sys.path.insert(0,str(Path(__file__).resolve().parent))
from ipc_client import rpc as control
def rpc(request):return control(a.state/'control.json',request)
def probe(name,kind='A'):
    return json.loads(subprocess.check_output([a.engine/'bin/dns-personnel','probe','--port',str(a.port),'--name',name,'--type',kind],text=True,timeout=15))
def wait_ready():
    deadline=time.monotonic()+60
    while time.monotonic()<deadline:
        if rpc({'op':'inspect'})['status']['running']:return
        time.sleep(.3)
    raise AssertionError('Engine did not become ready')
def passed(name):print('PASS '+name,flush=True)
wait_ready();info=rpc({'op':'inspect'});assert info['status']['root_in_use'];assert probe('korben.info')['ad'];passed('Recursive DNS + verified root')
assert probe('dnssec-failed.org')['rcode']==2;passed('Bogus DNSSEC rejected')
cert=rpc({'op':'certificate'})
wire=bytes([0x4b,0x44,1,0x20,0,1,0,0,0,0,0,1,6])+b'korben'+bytes([4])+b'info'+bytes([0,0,1,0,1,0,0,41,4,208,0,0,128,0,0,0])
with tempfile.TemporaryDirectory() as tmp:
    tmp=Path(tmp);ca=tmp/'ca.pem';ca.write_text(cert['ca_pem']);query=tmp/'query';query.write_bytes(wire);reply=tmp/'reply'
    for method in ['GET','POST']:
        url='https://127.0.0.1:'+str(a.doh_port)+'/dns-query'
        args=['curl','--fail','--silent','--show-error','--http2','--noproxy','*','--max-time','20','--cacert',str(ca),'--output',str(reply),'--write-out','%{http_code} %{http_version}']
        if method=='POST':args+=['--header','Content-Type: application/dns-message','--data-binary','@'+str(query)]
        else:url+='?dns='+base64.urlsafe_b64encode(wire).decode().rstrip('=')
        result=subprocess.check_output(args+[url],text=True,timeout=25);assert result=='200 2';data=reply.read_bytes();assert data[3]&15==0 and data[3]&32;passed('Verified HTTP/2 DoH '+method)
baseline=info['preferences'];prefs=json.loads(json.dumps(baseline));prefs['zones']=[{'suffix':'port-private','records':[{'host':'nas','ip':'192.168.3.9'},{'host':'nas','ip':'2001:db8::9'}]}];prefs['activity_until']=int(time.time())+299
rpc({'op':'configure','preferences':prefs});assert probe('nas.port-private')['addresses']==['192.168.3.9'];assert probe('nas.port-private','AAAA')['addresses']==['2001:db8::9'];assert probe('absent.port-private')['rcode']==3;passed('Private IPv4/IPv6 and local NXDOMAIN')
time.sleep(.4);assert any(v['domain']=='nas.port-private' for v in rpc({'op':'inspect'})['activity']);passed('Real replies in RAM activity')
rpc({'op':'configure','preferences':baseline});rpc({'op':'stop'});assert not rpc({'op':'inspect'})['status']['running'];passed('Pause and configuration restoration')
