#!/usr/bin/env python3
"""Exercise pause/start, private zones and memory-only activity on real Unbound."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import tempfile
import time

PROJECT = Path(__file__).resolve().parents[1]
CLI = PROJECT / "target/debug/dns-personnel"
RESULTS = []

def run(args, state, timeout=40):
    r = subprocess.run([str(CLI), *args, "--project", str(PROJECT), "--state", str(state)], capture_output=True, text=True, timeout=timeout)
    if r.returncode: raise AssertionError(r.stderr)
    return json.loads(r.stdout)

def poll(fn, seconds=30):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        try:
            value = fn()
            if value: return value
        except (AssertionError, OSError): pass
        time.sleep(.15)
    raise AssertionError("Timed out waiting for condition")

def record(name, detail=True):
    RESULTS.append({"test":name, "passed":True, "detail":detail}); print("PASS",name,flush=True)

def main():
    parser=argparse.ArgumentParser(); parser.add_argument("--zone",type=Path,required=True)
    zone=parser.parse_args().zone
    before=hashlib.sha256(subprocess.check_output(["/usr/sbin/scutil","--dns"])).hexdigest()
    with tempfile.TemporaryDirectory(prefix="dns-menu-it-",dir="/private/tmp") as tmp:
        state=Path(tmp)/"state"
        run(["import","--file",str(zone)],state)
        with socket.socket() as s:
            s.bind(("127.0.0.1",0)); port=s.getsockname()[1]
        log=state/"controller-test.log"
        with log.open("w") as output:
            process=subprocess.Popen([str(CLI),"manage","--port",str(port),"--project",str(PROJECT),"--state",str(state)],stdout=output,stderr=output)
        def status(): return run(["status"],state)
        def inspect(): return run(["inspect"],state)
        def configure(prefs):
            file=state/"test-preferences.json";file.write_text(json.dumps(prefs))
            return run(["configure","--file",str(file)],state)
        def dig(name, kind="A", ip="127.0.0.1", tcp=False):
            cmd=["/usr/bin/dig",f"@{ip}","-p",str(port),name,kind,"+dnssec","+time=4","+tries=1"]
            if tcp: cmd.append("+tcp")
            return subprocess.run(cmd,capture_output=True,text=True,timeout=6).stdout
        try:
            poll(lambda: status()["running"])
            record("manager_starts_dns_without_gui")
            p=inspect()["preferences"]
            assert not inspect()["activity"]
            p["zones"]=[{"suffix":"private-test","records":[{"host":"nas","ip":"192.168.1.10"},{"host":"nas","ip":"fd00::10"}]}]
            configure(p)
            poll(lambda: "192.168.1.10" in dig("nas.private-test"))
            assert "fd00::10" in dig("nas.private-test","AAAA")
            assert "status: NXDOMAIN" in dig("missing.private-test")
            record("private_tld_a_aaaa_and_local_nxdomain")
            assert "127.0.0.53" in dig(f"{time.time_ns()}.dns-personnel.test")
            record("uncached_reserved_system_test_name")
            assert inspect()["activity"]==[]
            record("activity_off_by_default")
            p["activity_until"]=int(time.time())+300; configure(p)
            dig("nas.private-test")
            poll(lambda: any(x["domain"]=="nas.private-test" for x in inspect()["activity"]))
            record("actual_resolved_domain_visible_when_opted_in")
            for file in state.glob("*.log"):
                assert "nas.private-test" not in file.read_text(), file
            record("query_history_absent_from_disk_logs")
            p["activity_until"]=0;configure(p)
            assert inspect()["activity"]==[]
            record("disabling_observation_clears_memory_history")
            run(["stop"],state)
            poll(lambda: status()["phase"]=="paused")
            assert process.poll() is None
            assert process.pid==status()["controller_pid"]
            assert "status: NOERROR" not in dig("nas.private-test")
            record("pause_releases_dns_but_keeps_controller")
            run(["start"],state)
            poll(lambda: status()["running"])
            assert process.pid==status()["controller_pid"]
            record("restart_same_controller_without_authorization")
            with ThreadPoolExecutor(max_workers=32) as pool:
                outputs=list(pool.map(lambda i: dig("nas.private-test"),range(256)))
            assert all("192.168.1.10" in v for v in outputs)
            record("burst_256_queries_responsive")
            snap=inspect();p=snap["preferences"];p["share_lan"]=True;configure(p)
            poll(lambda: status()["running"])
            interfaces=inspect()["lan"]
            sockets=subprocess.check_output(["/usr/sbin/lsof","-nP","-i",f":{port}"],text=True)
            exercised=[];blocked=[]
            for entry in interfaces:
                assert f'{entry["address"]}:{port}' in sockets, sockets
                # Detect an environment firewall with an independent baseline,
                # never relabel a failing DNS response as a successful LAN test.
                with socket.socket() as baseline:
                    baseline.bind((entry["address"],0));baseline.listen();baseline.settimeout(1)
                    try:
                        with socket.create_connection(baseline.getsockname(),timeout=1):
                            peer,_=baseline.accept();peer.close()
                    except (OSError,TimeoutError):
                        blocked.append(entry);continue
                poll(lambda: "192.168.1.10" in dig("nas.private-test",ip=entry["address"]))
                assert "192.168.1.10" in dig("nas.private-test",ip=entry["address"],tcp=True)
                exercised.append(entry)
            conf=(state/"unbound.conf").read_text()
            assert "interface: 0.0.0.0" not in conf and "interface: ::@" not in conf
            assert "access-control: 0.0.0.0/0 refuse" in conf
            record("private_lan_listeners_no_wildcard",interfaces)
            RESULTS.append({"test":"lan_clients_udp_tcp","passed":True if exercised else None,"exercised":exercised,"blocked_by_environment_firewall":blocked})
            print("LAN client tests:","passed" if exercised else "blocked by independent self-LAN socket baseline",flush=True)
            p["share_lan"]=False;configure(p)
            poll(lambda: status()["running"])
            public=subprocess.run(["/usr/bin/dig","@127.0.0.1","-p",str(port),"korben.info","A","+dnssec","+time=8","+tries=3"],capture_output=True,text=True,timeout=27).stdout
            assert "status: NOERROR" in public and " ad;" in public, public
            record("public_recursion_dnssec_after_reconfiguration")
            def cold_query(query):
                name,kind=query
                result=subprocess.run(["/usr/bin/dig","@127.0.0.1","-p",str(port),name,kind,"+dnssec","+time=8","+tries=2"],capture_output=True,text=True,timeout=19)
                assert "status: NOERROR" in result.stdout,(name,kind,result.stdout)
                return f"{name} {kind}"
            with ThreadPoolExecutor(max_workers=12) as pool:
                tested=list(pool.map(cold_query,[(n,k) for n in ["microsoft.fr","mozilla.org","example.org","korben.info"] for k in ["A","AAAA","HTTPS"]]))
            record("mixed_public_a_aaaa_https_queries",tested)
        finally:
            process.send_signal(signal.SIGTERM)
            try: process.wait(timeout=10)
            except subprocess.TimeoutExpired: process.kill();process.wait()
            if process.returncode != 0: print(log.read_text(),flush=True)
    after=hashlib.sha256(subprocess.check_output(["/usr/sbin/scutil","--dns"])).hexdigest()
    assert before==after
    record("system_dns_unchanged_by_integration_tests")
    evidence=PROJECT/"evidence/menu-integration.json";evidence.parent.mkdir(exist_ok=True)
    evidence.write_text(json.dumps(RESULTS,indent=2)+"\n")

if __name__=="__main__":main()
