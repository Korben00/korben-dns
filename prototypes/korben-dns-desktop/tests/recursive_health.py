#!/usr/bin/env python3
"""Real Unbound fault injection on isolated ports; no host DNS/trust changes.

Keeps cache/local responses alive while disabling public resolution, then
checks automatic in-place recovery, command responsiveness and saved policy.
"""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import socket
import struct
import subprocess
import tempfile
import threading
import time
import traceback
from ipc_client import rpc
from filter_policy_matrix import question

# These must match the production monitor's independent authority groups.
# Keep the former example.org/.net domain-only regression in health_scenarios.py.
PROBES = ['example.com', 'iana.org', 'ripe.net', 'nlnetlabs.nl']

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--engine',type=Path,required=True)
    p.add_argument('--cli',type=Path,required=True)
    p.add_argument('--root-state',type=Path,required=True)
    p.add_argument('--evidence',type=Path,required=True)
    p.add_argument('--macos',action='store_true')
    p.add_argument('--timeouts',action='store_true')
    p.add_argument('--persistent',action='store_true',help='Reapply the test fault after repair to verify restart backoff')
    p.add_argument('--single',action='store_true',help='One TLD fails while the other stays healthy; no restart is expected')
    p.add_argument('--delegated',action='store_true',help='TLDs and cached root stay healthy while delegated-domain resolution fails')
    p.add_argument('--late-network',action='store_true',help='Keep delegated recursion unavailable for 40 seconds after a wake restart, then restore it')
    a=p.parse_args(); passed=[]; errors=[]; latencies=[]; controller=None
    if a.late_network:a.delegated=True;a.persistent=True
    before=subprocess.check_output(['/usr/sbin/scutil','--dns']) if a.macos else None
    def free():
        with socket.socket() as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]
    with tempfile.TemporaryDirectory(prefix='kdh-',dir='/private/tmp' if a.macos else None) as temporary:
        state=Path(temporary);engine=a.engine.resolve();cli=a.cli.resolve();dns=free();doh=free()
        generation=json.loads((a.root_state/'active-root.json').read_text())
        shutil.copy2(a.root_state/'active-root.json',state/'active-root.json')
        shutil.copytree(a.root_state/'roots'/generation,state/'roots'/generation)
        prefs={'enabled':True,'share_lan':False,'manage_system_dns':False,'activity_until':0,
               'zones':[{'suffix':'health-lab','records':[{'host':'nas','ip':'192.168.17.8'}]}],
               'filtering':{'enabled':True,'sources':[],'allow':[],'block':['||doubleclick.net^']}}
        (state/'preferences.json').write_text(json.dumps(prefs))
        control=engine/('tools/unbound-control.exe' if os.name=='nt' else '.runtime/unbound/sbin/unbound-control')
        def ctl(*args):
            r=subprocess.run([control,'-c',state/'unbound.conf',*args],capture_output=True,text=True,timeout=6)
            assert r.returncode==0,r.stdout+r.stderr
            return r.stdout
        def call(value):
            start=time.monotonic()
            if a.macos:
                with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
                    s.settimeout(5);s.connect(str(state/'m.sock'));s.sendall(json.dumps(value).encode());s.shutdown(socket.SHUT_WR);data=b''
                    while chunk:=s.recv(65536):data+=chunk
                answer=json.loads(data);assert 'error' not in answer,answer
            else:answer=rpc(state/'control.json',value)
            latencies.append(round(time.monotonic()-start,3));return answer
        def status():return json.loads((state/'status.json').read_text())
        def pid():
            ids=re.findall(r'unbound(?:\.exe)?\[(\d+):',(state/'unbound.log').read_text(errors='replace'))
            return int(ids[-1]) if ids else None
        def wait(fn,seconds=100):
            end=time.monotonic()+seconds
            while time.monotonic()<end:
                assert controller.poll() is None,'Controller exited'
                try:
                    result=fn()
                    if result:return result
                except (OSError,ValueError,KeyError,AssertionError):pass
                time.sleep(.15)
            raise AssertionError('Deadline exceeded: '+str(status()))
        def query(name,kind=1,timeout=3):
            wire=(struct.pack('!HHHHHH',0x4b44,0x100,1,0,0,0)+b'\0'+struct.pack('!HH',kind,1)) if name=='.' else question(name,kind)
            with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
                s.settimeout(timeout);s.sendto(wire,('127.0.0.1',dns));data=s.recv(4096)
            assert data[:2]==wire[:2]
            return data[3]&15,data
        def passed_check(name):passed.append(name);print('PASS '+name,flush=True)
        if a.macos:
            subprocess.run([cli,'tls-prepare','--project',engine,'--state',state],check=True,capture_output=True)
        log=(state/'controller.log').open('w')
        controller=subprocess.Popen([cli,'manage' if a.macos else 'run','--project',engine,'--state',state,'--port',str(dns),'--doh-port',str(doh)],stdout=log,stderr=log)
        stop=threading.Event()
        def inspect_loop():
            while not stop.wait(.2):
                try:call({'op':'inspect'})
                except Exception as error:errors.append('IPC while recursion failed: '+str(error));return
        poller=None; fault_stop=threading.Event(); fault_thread=None
        try:
            wait(lambda:status().get('health',{}).get('state')=='healthy')
            wait(lambda:query('example.org')[0]==0)
            if a.delegated:wait(lambda:query('com',6)[0]==0 and query('org',6)[0]==0)
            first=pid();start=time.monotonic();base_recoveries=status()['health']['recoveries'];last_checked=status()['health']['checked_at']
            assert query('nas.health-lab')[0]==0 and query('doubleclick.net')[0]==3
            # A configured local zone is fault injection into this test engine
            # only. It is not persisted and a clean relaunch removes the fault.
            mode='always_deny' if a.timeouts else 'always_refuse'
            fault_names=['com.'] if a.single else [name+'.' for name in PROBES] if a.delegated else ['com.','org.','net.','nl.']
            for name in fault_names:ctl('local_zone',name,mode)
            if a.persistent:
                def hold_fault():
                    while not fault_stop.wait(.1):
                        for name in fault_names:
                            try:ctl('local_zone',name,mode)
                            except (AssertionError,subprocess.TimeoutExpired):pass
                fault_thread=threading.Thread(target=hold_fault);fault_thread.start()
            assert query('health.dns-personnel.test')[0]==0
            assert query('.',48)[0]==0
            if a.delegated:
                assert query('com',6)[0]==0 and query('org',6)[0]==0
                passed_check('Fresh TLD SOAs still succeed while delegated-domain lookups fail')
            try:
                assert (query('example.org',timeout=1)[0]==0) == a.single
            except TimeoutError:
                assert a.timeouts
            passed_check('One TLD fails while another resolves' if a.single else 'Reproduced: cached root and synthetic local DNS pass while public resolution fails')
            poller=threading.Thread(target=inspect_loop);poller.start()
            expected_recoveries=0 if a.single else 1
            if a.late_network:
                repairs=status()['health'].get('cache_repairs',0)
                call({'op':'reconnect'})
                wait(lambda:status()['running'] and pid()!=first,45)
                passed_check('Wake replaces the resolver while the network is still unavailable')
                time.sleep(40)
                wait(lambda:status()['health']['state']=='degraded',20)
                assert status()['health']['cache_repairs']>repairs
                fault_stop.set();fault_thread.join(timeout=10)
                for name in fault_names:ctl('local_zone_remove',name)
                restored=time.monotonic()
                wait(lambda:status()['health']['state']=='healthy',40)
                assert time.monotonic()-restored<40
                expected_recoveries=status()['health']['recoveries']-base_recoveries
                assert expected_recoveries<=1
                passed_check('Late network return restores fresh delegated DNS automatically with bounded failed-cache cleanup')
            elif a.single:
                wait(lambda:status()['health']['checked_at']>last_checked and status()['health']['state']=='partial',90)
                assert pid()==first and status()['health']['recoveries']==base_recoveries
                for name in fault_names:ctl('local_zone_remove',name)
                passed_check('An isolated TLD failure does not restart the resolver or claim a global outage')
            else:
                wait(lambda:status().get('health',{}).get('recoveries',0)>base_recoveries and status()['running'] and pid()!=first,110)
            recovery_seconds=round(time.monotonic()-start,3)
            if a.persistent and not a.late_network:
                wait(lambda:status()['health']['state']=='degraded',35)
                after=pid();time.sleep(35)
                assert pid()==after and status()['health']['recoveries']==base_recoveries+1
                passed_check('Persistent upstream failure stays visible and does not create a restart loop')
                fault_stop.set();fault_thread.join(timeout=10)
                for name in fault_names:ctl('local_zone_remove',name)
            wait(lambda:status()['health']['state']=='healthy',90 if a.single else 35)
            wait(lambda:query('example.org')[0]==0)
            assert query('nas.health-lab')[0]==0 and query('doubleclick.net')[0]==3
            assert json.loads((state/'preferences.json').read_text())==prefs
            passed_check('Unrelated resolution, filtering and private names remain available' if a.single else 'Automatic recovery restores real DNS and preserves filtering and private names')
            assert max(latencies,default=0)<5
            passed_check('Controller remains alive and responsive during delayed recursive health checks')
            after=pid();time.sleep(8)
            assert pid()==after and status()['health']['recoveries']==base_recoveries+expected_recoveries
            passed_check('No restart occurs for an isolated TLD failure' if a.single else 'Wake and a delayed network return do not cause activation/deactivation flapping' if a.late_network else 'One failure episode causes one recovery, without activation/deactivation flapping')
            stop.set();poller.join(timeout=6);assert not errors,errors
            call({'op':'stop'});wait(lambda:status()['phase']=='paused')
            time.sleep(7);assert not status()['running'] and not json.loads((state/'preferences.json').read_text())['enabled']
            passed_check('Pause remains authoritative and is not undone by the watchdog')
            call({'op':'shutdown'});controller.wait(timeout=20)
            if a.macos:assert subprocess.check_output(['/usr/sbin/scutil','--dns'])==before
            passed_check('Quit stops the test engine and leaves host DNS unchanged')
        except Exception as error:
            errors.append(str(error));print(traceback.format_exc(),flush=True)
            for name in ['controller.log','unbound.log']:
                print(name+': '+(state/name).read_text(errors='replace')[-3500:],flush=True)
            recovery_seconds=None
        finally:
            fault_stop.set()
            if fault_thread:fault_thread.join(timeout=10)
            stop.set()
            if poller:poller.join(timeout=6)
            if controller.poll() is None:
                try:call({'op':'shutdown'});controller.wait(timeout=20)
                except Exception:controller.terminate();controller.wait(timeout=10)
            log.close()
    report={'platform':os.name,'scope':'Real controller and Unbound on isolated ports; public recursion failure injected without changing host network or trust.',
            'fault':'late_network' if a.late_network else 'single_tld' if a.single else 'timeout' if a.timeouts else 'delegated_persistent' if a.delegated and a.persistent else 'delegated' if a.delegated else 'persistent' if a.persistent else 'refused','passed':passed,'errors':errors,'recovery_seconds':recovery_seconds,'max_control_seconds':max(latencies,default=0)}
    a.evidence.parent.mkdir(parents=True,exist_ok=True);a.evidence.write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps(report),flush=True)
    if errors:raise SystemExit(1)
if __name__=='__main__':main()
