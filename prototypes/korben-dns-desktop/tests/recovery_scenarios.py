#!/usr/bin/env python3
"""Real product recovery, recursive DNS and verified DoH on isolated ports.

--freeze on Unix pauses only this test controller and its children. It does
not put the host to sleep, change system DNS, or touch certificate trust.
"""
import argparse,base64,hashlib,json,os,re,shutil,signal,socket,struct,subprocess,sys,tempfile,time,traceback
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from ipc_client import rpc
from filter_policy_matrix import question,read_exact

def main():
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('--engine',type=Path,required=True);p.add_argument('--root-state',type=Path,required=True);p.add_argument('--evidence',type=Path,required=True);p.add_argument('--macos',action='store_true');p.add_argument('--freeze',action='store_true');a=p.parse_args()
 engine=a.engine.resolve();passed=[];failures=[];durations=[];queries=0
 def free():
  with socket.socket() as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]
 with tempfile.TemporaryDirectory(prefix='kdw-',dir='/private/tmp' if a.macos else None) as tmp:
  state=Path(tmp);dns,doh=free(),free();generation=json.loads((a.root_state/'active-root.json').read_text())
  shutil.copy2(a.root_state/'active-root.json',state/'active-root.json');shutil.copytree(a.root_state/'roots'/generation,state/'roots'/generation)
  prefs={'enabled':True,'share_lan':False,'manage_system_dns':False,'activity_until':0,'zones':[{'suffix':'wake-lab','records':[{'host':'nas','ip':'192.168.17.8'}]}],'filtering':{'enabled':True,'sources':[],'allow':[],'block':['||doubleclick.net^']}}
  (state/'preferences.json').write_text(json.dumps(prefs))
  cli=engine/('dns-personnel' if a.macos else 'bin/dns-personnel.exe' if os.name=='nt' else 'bin/dns-personnel')
  if a.macos:subprocess.run([cli,'tls-prepare','--project',engine,'--state',state],capture_output=True,check=True)
  log=(state/'run.log').open('w');child=subprocess.Popen([cli,'manage' if a.macos else 'run','--project',engine,'--state',state,'--port',str(dns),'--doh-port',str(doh)],stdout=log,stderr=log)
  frozen=[]
  def call(value):
   if not a.macos:return rpc(state/'control.json',value)
   with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
    s.settimeout(30);s.connect(str(state/'m.sock'));s.sendall(json.dumps(value).encode());s.shutdown(socket.SHUT_WR);data=b''
    while block:=s.recv(65536):data+=block
    result=json.loads(data);assert 'error' not in result,result;return result
  def status():return json.loads((state/'status.json').read_text())
  def pid():
   lines=(state/'unbound.log').read_text(errors='replace');ids=re.findall(r'unbound(?:\.exe)?\[(\d+):',lines)
   return int(ids[-1]) if ids else None
  def wait(fn,seconds=70):
   end=time.monotonic()+seconds;last=''
   while time.monotonic()<end:
    assert child.poll() is None,'Controller exited: '+(state/'run.log').read_text()[-1000:]
    try:
     result=fn()
     if result:return result
    except (OSError,ValueError,KeyError,AssertionError) as error:last=str(error)
    time.sleep(.1)
   raise AssertionError('Timed out: '+last+' '+str(status()))
  def query(name='example.org',kind=1,transport='udp4'):
   nonlocal queries
   queries+=1;wire=question(name,kind)
   if transport.startswith('doh'):
    file=state/'q.bin';reply=state/'reply.bin';file.write_bytes(wire);curl=engine/'tools/curl.exe' if os.name=='nt' else Path('/usr/bin/curl')
    cmd=[str(curl),'--disable','--fail','--silent','--show-error','--http2','--noproxy','*','--max-time','12','--cacert',str(state/'tls/ca.pem'),'--output',str(reply),'--write-out','%{http_version}']
    if os.name=='nt':cmd+=['--ssl-revoke-best-effort']
    url=f'https://127.0.0.1:{doh}/dns-query'
    if transport=='doh-get':url+='?dns='+base64.urlsafe_b64encode(wire).decode().rstrip('=')
    else:cmd+=['--header','Content-Type: application/dns-message','--data-binary','@'+str(file)]
    r=subprocess.run(cmd+[url],capture_output=True,text=True,timeout=16);assert r.returncode==0 and r.stdout=='2',r.stderr+r.stdout;data=reply.read_bytes()
   else:
    ipv6=transport.endswith('6');tcp=transport.startswith('tcp')
    with socket.socket(socket.AF_INET6 if ipv6 else socket.AF_INET,socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as s:
     s.settimeout(10);peer=('::1' if ipv6 else '127.0.0.1',dns)
     if tcp:s.connect(peer);s.sendall(struct.pack('!H',len(wire))+wire);data=read_exact(s,struct.unpack('!H',read_exact(s,2))[0])
     else:s.sendto(wire,peer);data=s.recv(65535)
   assert data[:2]==wire[:2];return data[3]&15,data
  def ok(name):passed.append(name);print('PASS '+name,flush=True)
  def validate():
   for transport in ['udp4','udp6','tcp4','tcp6','doh-get','doh-post']:
    assert query('nas.wake-lab',transport=transport)[0]==0
    for kind in [1,28,16,65]:assert query('doubleclick.net',kind,transport)[0]==3
   wait(lambda:query('example.org')[0]==0)
  def descendants():
   rows=subprocess.check_output(['ps','-axo','pid=,ppid='],text=True).splitlines();pairs=[tuple(map(int,r.split())) for r in rows if len(r.split())==2];found={child.pid}
   for _ in range(4):found.update(pid for pid,parent in pairs if parent in found)
   return found
  try:
   wait(lambda:status()['running'] and pid());validate();original_pid=child.pid;ca=hashlib.sha256((state/'tls/ca.pem').read_bytes()).hexdigest();original=json.loads((state/'preferences.json').read_text())
   ok('Cold recursive DNS, private domains, personal blocks, IPv4/IPv6 and verified HTTP2 DoH all work')
   for cycle in range(3):
    if cycle:time.sleep(5.2)
    before=pid();began=time.monotonic()
    for _ in range(8):call({'op':'reconnect'})
    wait(lambda:status()['running'] and pid()!=before,45);durations.append(round(time.monotonic()-began,3));after=pid();validate();time.sleep(5.3)
    assert pid()==after and child.pid==original_pid and child.poll() is None
   ok('Three wake bursts each replace the resolver once, preserve the controller and re-establish DNS and DoH')
   assert json.loads((state/'preferences.json').read_text())==original and hashlib.sha256((state/'tls/ca.pem').read_bytes()).hexdigest()==ca
   ok('Resume preserves DNS intent, filtering, private names and the already authorized certificate')
   call({'op':'stop'});wait(lambda:status()['phase']=='paused');last=pid()
   for _ in range(8):call({'op':'reconnect'})
   time.sleep(3);assert not status()['running'] and pid()==last and not json.loads((state/'preferences.json').read_text())['enabled']
   ok('Wake while paused never starts DNS or changes the saved paused intent')
   call({'op':'start'});wait(lambda:status()['running'] and pid()!=last);validate()
   ok('Manual start after a paused wake uses saved filters, private domains and DoH')
   if a.freeze and os.name!='nt':
    before=pid();frozen=sorted(descendants());guard=next(v for v in frozen if v not in [child.pid,before])
    for process in frozen:
     try:os.kill(process,signal.SIGSTOP)
     except ProcessLookupError:pass
    print('PAUSE controller/guard/resolver for 50 seconds; host stays awake',flush=True);time.sleep(50)
    os.kill(guard,signal.SIGCONT);time.sleep(.6) # Deliberately schedule the watchdog first.
    for process in frozen:
     try:os.kill(process,signal.SIGCONT)
     except ProcessLookupError:pass
    frozen=[];wait(lambda:status()['running'] and pid()!=before,45);validate()
    ok('Collective 50-second suspension survives watchdog-first resume and automatically recreates the resolver')
   call({'op':'shutdown'});child.wait(timeout=20);ok('Graceful Quit leaves no test controller or resolver')
  except Exception as error:
   failures.append({'error':str(error),'trace':traceback.format_exc(),'controller_log':(state/'run.log').read_text(errors='replace')[-2000:],'unbound_log':(state/'unbound.log').read_text(errors='replace')[-2000:] if (state/'unbound.log').exists() else ''});print('FAIL '+str(error),flush=True)
  finally:
   for process in frozen:
    try:os.kill(process,signal.SIGCONT)
    except ProcessLookupError:pass
   if child.poll() is None:
    try:call({'op':'shutdown'});child.wait(timeout=20)
    except Exception:child.kill();child.wait()
   log.close()
 report={'platform':sys.platform,'version':json.loads((Path(__file__).resolve().parents[2]/'korben-dns-version.json').read_text())['version'],'scope':'Real production controller and Unbound on isolated ports; no system DNS or trust changes. Collective process suspension is a scheduling-gap test, not physical machine sleep.','passed':passed,'failures':failures,'queries':queries,'recovery_seconds':durations}
 a.evidence.parent.mkdir(parents=True,exist_ok=True);a.evidence.write_text(json.dumps(report,indent=2)+'\n');print(json.dumps({'passed':len(passed),'failed':len(failures),'queries':queries,'recovery_seconds':durations}))
 if failures:raise SystemExit(1)
if __name__=='__main__':main()
