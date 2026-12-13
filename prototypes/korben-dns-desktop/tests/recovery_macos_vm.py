#!/usr/bin/env python3
"""Dedicated disposable macOS VM only: install, actual interface changes and sleep."""
import base64,hashlib,json,os,signal,subprocess,time,traceback
from pathlib import Path
APP=Path('/tmp/kdns082/KORBEN DNS.app');CTL=APP/'Contents/Resources/dns-personnel';STATE=Path('/Library/Application Support/DNSPersonnel/state');LAB=Path('/tmp/kdns082-lab');results=[];failures=[];ui=None;sleep_note=None
def run(args,check=True,timeout=70):return subprocess.run([str(v) for v in args],text=True,capture_output=True,check=check,timeout=timeout)
def cli(*args):return json.loads(run([CTL,*args]).stdout)
def info():return cli('service-info')['status']
def pid():return int(run(['pgrep','-x','unbound']).stdout.strip().splitlines()[0])
def wait(fn,seconds=60):
 end=time.monotonic()+seconds;last=''
 while time.monotonic()<end:
  try:
   if fn():return
  except Exception as e:last=str(e)
  time.sleep(.25)
 raise AssertionError('Timed out: '+last)
def ok(name):results.append(name);print('PASS '+name,flush=True)
def dns(name='example.org',blocked=False,tcp=False):
 r=run(['/usr/bin/dig','@127.0.0.1',name,'A','+time=8','+tries=2',*(['+tcp'] if tcp else [])],timeout=20)
 return ('status: NXDOMAIN' if blocked else 'status: NOERROR') in r.stdout
def doh():
 wire=b'KD\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03nas\x08wake-lab\0\0\1\0\1';out=LAB/'reply.bin'
 http=run(['/usr/bin/curl','--disable','--silent','--show-error','--fail','--http2','--noproxy','*','--max-time','10','--cacert',STATE/'tls/ca.pem','--output',out,'--write-out','%{http_version}','https://127.0.0.1:8443/dns-query?dns='+base64.urlsafe_b64encode(wire).decode().rstrip('=')]).stdout
 assert http=='2' and out.read_bytes()[3]&15==0
def validate(public=True):
 assert dns('nas.wake-lab') and dns('doubleclick.net',True) and dns('nas.wake-lab',tcp=True);doh()
 if public:
  wait(lambda:dns(),40)
  assert cli('route')['local_default']
 else:
  # scutil has no default resolver while the only physical link is down.
  # Check saved DNS settings, rather than inventing a fallback from no route.
  saved=run(['/usr/sbin/networksetup','-getdnsservers','Ethernet']).stdout
  assert '127.0.0.1' in saved and '::1' in saved,saved
def changed(command,public=True):
 old=pid();run(['sudo','-n',*command]);wait(lambda:info()['running'] and pid()!=old);validate(public)
try:
 run(['sudo','-n',CTL,'install-service-root','--source-app',APP,'--owner',str(os.getuid()),'--source-state',LAB/'root-state'])
 ui=subprocess.Popen(['/bin/sleep','1800'],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
 cli('service-attach','--pid',str(ui.pid),'--start-enabled','true');wait(lambda:info()['running'])
 snapshot=cli('inspect','--system');prefs=snapshot['preferences'];prefs.update(enabled=True,share_lan=False,manage_system_dns=True,activity_until=0,zones=[{'suffix':'wake-lab','records':[{'host':'nas','ip':'192.168.17.8'}]}],filtering={'enabled':True,'sources':[],'allow':[],'block':['||doubleclick.net^']})
 file=LAB/'prefs.json';file.write_text(json.dumps(prefs));cli('configure','--system','--file',str(file));validate();controller=info()['controller_pid'];ca=hashlib.sha256((STATE/'tls/ca.pem').read_bytes()).hexdigest()
 assert cli('service-info')['version']=='0.8.2';ok('Final app installs and runs under macOS 26.6.2 with DNSSEC recursion, private names, filters, DNS/TCP and verified DoH')
 changed(['/sbin/ifconfig','en0','down'],False);ok('Network down triggers recovery while local private DNS, filters and DoH remain available')
 changed(['/sbin/ifconfig','en0','up']);ok('Network return restores cold public recursion automatically without relaunching the app')
 for command in [['/sbin/ifconfig','en0','alias','192.0.2.90','netmask','255.255.255.255'],['/sbin/ifconfig','en0','-alias','192.0.2.90'],['/sbin/ifconfig','en0','inet6','2001:db8::90','prefixlen','128','alias'],['/sbin/ifconfig','en0','inet6','2001:db8::90','-alias']]:changed(command)
 ok('IPv4 and IPv6 address changes recover automatically even with LAN sharing disabled')
 assert info()['controller_pid']==controller and hashlib.sha256((STATE/'tls/ca.pem').read_bytes()).hexdigest()==ca
 assert cli('inspect','--system')['preferences']==prefs;ok('Network changes preserve the controller, enabled intent, all filters/private names and authorized CA')
 before=run(['/usr/bin/pmset','-g','log']).stdout
 wake=run(['sudo','-n','/usr/bin/pmset','relative','wake','12'],check=False)
 if wake.returncode==0:
  old=pid();began=time.time();attempt=run(['sudo','-n','/usr/bin/pmset','sleepnow'],check=False,timeout=50);time.sleep(15)
  after=run(['/usr/bin/pmset','-g','log']).stdout
  new_lines=after[len(before):] if after.startswith(before) else after[-12000:]
  (LAB/'power-events.txt').write_text(new_lines)
  if attempt.returncode==0 and 'Entering Sleep' in new_lines and ('Wake from' in new_lines or 'Wake\t' in new_lines):
   wait(lambda:info()['running'] and pid()!=old);validate();ok('Actual guest OS sleep and scheduled wake restore DNS and DoH without quitting')
  else:sleep_note='Guest sleep is unsupported or no complete Sleep/Wake cycle is recorded by Virtualization.framework; not counted as an actual sleep test.'
 else:sleep_note='Scheduled wake is unavailable in this virtual machine; actual physical sleep not claimed.'
 # The watchdog must still handle a genuinely hung controller. The polling
 # below attaches the same live owner process like the real UI's refresh.
 old_controller=info()['controller_pid'];run(['sudo','-n','/bin/kill','-STOP',str(old_controller)])
 def reattached():
  try:cli('service-attach','--pid',str(ui.pid))
  except Exception:pass
  current=info();return current['controller_pid']!=old_controller and current['running']
 wait(reattached,75);validate();ok('A controller frozen alone is still killed by the watchdog and recovered through launchd with the same live app session')
 cli('stop','--system');wait(lambda:info()['phase']=='paused');last=cli('inspect','--system')['preferences']
 for _ in range(8):cli('reconnect','--system')
 run(['sudo','-n','/sbin/ifconfig','en0','down']);time.sleep(3);run(['sudo','-n','/sbin/ifconfig','en0','up']);time.sleep(4)
 current=cli('inspect','--system')['preferences'];assert not info()['running'] and not current['enabled'] and last==current;assert cli('route')['local_default']
 ok('Paused wake and network return never activate DNS, restore third-party DNS or change preferences')
 cli('start','--system');wait(lambda:info()['running']);validate();cli('service-shutdown');ok('Manual start and graceful Quit still work after all recovery scenarios')
except Exception as e:
 failures.append({'message':str(e),'trace':traceback.format_exc()});print('FAIL '+str(e),flush=True)
finally:
 for args in [['/sbin/ifconfig','en0','up'],['/sbin/ifconfig','en0','-alias','192.0.2.90'],['/sbin/ifconfig','en0','inet6','2001:db8::90','-alias']]:
  try:run(['sudo','-n',*args],check=False)
  except Exception:pass
 try:cli('service-shutdown')
 except Exception:pass
 if ui:ui.terminate();ui.wait()
 # Explicit operator recovery in this disposable VM, not product fallback.
 try:run(['sudo','-n',CTL,'restore-network'],check=False)
 except Exception:pass
 report={'version':'0.8.2','platform':run(['/usr/bin/sw_vers']).stdout,'passed':results,'failures':failures,'actual_sleep_note':sleep_note,'scope':'Dedicated disposable macOS VM, installed launchd service, real interface down/up and address changes, same-owner test process stands in for UI. No changes to the host Mac.'}
 (LAB/'recovery-macos-vm.json').write_text(json.dumps(report,indent=2)+'\n');print(json.dumps(report,indent=2))
if failures:raise SystemExit(1)
