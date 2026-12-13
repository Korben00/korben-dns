#!/usr/bin/env python3
"""Real DNS policy truth tables against a positive-only local DNS authority.

Runs the private test-binary compiler protocol, never changes host DNS or trust.
No public resolver or public DNS answer is used as the correctness oracle.
"""
import argparse
import base64
import hashlib
from concurrent.futures import ThreadPoolExecutor
import itertools
import json
import os
from pathlib import Path
import random
import socket
import struct
import subprocess
import tempfile
import threading
import time
import traceback

ZONE = 'matrix.example'
NAMES = [ZONE, 'ads.'+ZONE, 'x.ads.'+ZONE, 'y.x.ads.'+ZONE,
         'ok.ads.'+ZONE, 'z.ok.ads.'+ZONE, 'deep.z.ok.ads.'+ZONE,
         'peer.ads.'+ZONE, 'other.'+ZONE, 'notads.'+ZONE,
         'ads.'+ZONE+'.'+ZONE, 'xn--bcher-kva.'+ZONE]
URLS = ['https://lists%d.example.org/dns.txt' % i for i in range(8)]

def encode_name(name):
    return b''.join(bytes([len(s)])+s.encode('ascii') for s in name.rstrip('.').split('.'))+b'\0'

def question(name, kind=1):
    return struct.pack('!HHHHHH', 0x4b44, 0x100, 1, 0, 0, 0)+encode_name(name)+struct.pack('!HH',kind,1)

def read_exact(stream,n):
    data=b''
    while len(data)<n:
        block=stream.recv(n-len(data))
        if not block: raise OSError('DNS stream closed')
        data+=block
    return data

class Authority:
    """Every ordinary fixture name exists, including arbitrary descendants."""
    def __init__(self):
        self.udp=socket.socket();self.udp.close()
        self.udp=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
        self.udp.bind(('127.0.0.1',0));self.port=self.udp.getsockname()[1]
        self.tcp=socket.socket();self.tcp.bind(('127.0.0.1',self.port));self.tcp.listen()
        self.calls=0;self.closed=False;self.udp_resets=[]
        self.delay_name=None;self.pending=threading.Event();self.release=threading.Event();self.release.set()
        for fn in [self.run_udp,self.run_tcp]: threading.Thread(target=fn,daemon=True).start()
    def answer(self,query):
        labels=[];offset=12
        while query[offset]:
            size=query[offset];offset+=1;labels.append(query[offset:offset+size].decode().lower());offset+=size
        offset+=1;kind=struct.unpack('!H',query[offset:offset+2])[0];end=offset+4
        name='.'.join(labels);self.calls+=1
        if name==self.delay_name:
            self.delay_name=None;self.pending.set();self.release.wait(8)
        # A known negative fixture is separate from the positive-only matrix.
        if name=='missing.'+ZONE:
            return query[:2]+struct.pack('!HHHHH',0x8583,1,0,0,0)+query[12:end]
        cname_target = ('target.ads.'+ZONE) if name in ['alias.'+ZONE,'slowalias.'+ZONE] else None
        def rr(owner,typ,data):return encode_name(owner)+struct.pack('!HHIH',typ,1,600,len(data))+data
        records=b'';count=0
        if cname_target:
            records=rr(name,5,encode_name(cname_target));count=1;name=cname_target
        data={1:socket.inet_aton('192.0.2.88'),28:socket.inet_pton(socket.AF_INET6,'2001:db8::88'),16:b'\x07fixture',65:b'\x00\x01\x00'}.get(kind)
        if data is not None:records+=rr(name,kind,data);count+=1
        return query[:2]+struct.pack('!HHHHH',0x8580,1,count,0,0)+query[12:end]+records
    def run_udp(self):
        while not self.closed:
            try:
                data,peer=self.udp.recvfrom(65535);self.udp.sendto(self.answer(data),peer)
            except ConnectionResetError as error:
                # Winsock reports ICMP port-unreachable after a delayed
                # reply to an outbound resolver socket cancelled by +d.
                # That must not kill the fixture's authoritative server.
                self.udp_resets.append(str(error))
            except OSError:
                if self.closed:return
                raise
    def run_tcp(self):
        while not self.closed:
            try:
                connection,_=self.tcp.accept()
                with connection:
                    data=read_exact(connection,struct.unpack('!H',read_exact(connection,2))[0]);reply=self.answer(data)
                    connection.sendall(struct.pack('!H',len(reply))+reply)
            except OSError:
                if self.closed:return
    def close(self):
        self.closed=True;self.udp.close();self.tcp.close()

def matches(name,base,scope):
    # Independent oracle: compare DNS labels, never substrings or RPZ records.
    labels=name.lower().rstrip('.').split('.');suffix=base.lower().rstrip('.').split('.')
    return labels==suffix if scope=='exact' else len(labels)>=len(suffix)+(scope=='desc') and labels[-len(suffix):]==suffix

def raw(rule):
    scope,allow,name=rule
    return ('@@' if allow else '')+('||'+name+'^' if scope=='tree' else '|'+name+'|')

def oracle(case,name):
    if not case.get('enabled',True):return False
    if any(matches(name,n,'tree') for n in case.get('allow',[])+['dns-personnel.test']+case.get('private_names',[])):return False
    if any(matches(name,n,s) for s,n in case.get('personal',[])):return True
    selected=[r for i,rules in enumerate(case.get('lists',[])) if case.get('source_enabled',[True]*8)[i] and i not in case.get('missing',[]) for r in rules]
    if any(allow and matches(name,n,s) for s,allow,n in selected):return False
    return any(not allow and matches(name,n,s) for s,allow,n in selected)

def wire_oracle(case,name):
    # RPZ first evaluates the original QNAME. A passthrough exception for
    # that name permits its complete CNAME chain; a separate direct query
    # for a blocked target must still fail. Priorities compare matching names.
    if not case.get('enabled',True):return False
    if any(matches(name,n,'tree') for n in case.get('allow',[])+['dns-personnel.test']+case.get('private_names',[])):return False
    if oracle(case,name):return True
    selected=[r for i,rules in enumerate(case.get('lists',[])) if case.get('source_enabled',[True]*8)[i] and i not in case.get('missing',[]) for r in rules]
    if any(allow and matches(name,n,s) for s,allow,n in selected):return False
    return oracle(case,case.get('wire_names',{}).get(name,name))

def scenarios(full):
    ad='ads.'+ZONE;ok='ok.'+ad;deep='deep.z.'+ok
    yield {'id':'empty'}
    longest='.'.join(['a'*63,'b'*63,'c'*63,'d'*13,ZONE])
    assert len(longest)==220
    for scope in ['exact','tree']:
        yield {'id':'max-name-block-'+scope,'names':[longest],'probe':longest,'lists':[[(scope,False,longest)]],'all_transports':True}
        yield {'id':'max-name-exception-'+scope,'names':[longest],'probe':longest,'lists':[[('tree',False,ZONE)],[(scope,True,longest)]],'all_transports':True}
    yield {'id':'max-name-personal-block','names':[longest],'probe':longest,'personal':[('tree',longest)],'all_transports':True}
    yield {'id':'max-name-personal-allow','names':[longest],'probe':longest,'personal':[('tree',ZONE)],'allow':[longest],'all_transports':True}
    descendant='.'.join(['a'*63,'b'*63,'c'*63,'d'*11,ZONE])
    yield {'id':'max-name-descendant-block','names':[descendant,'x.'+descendant],'probe':'x.'+descendant,'personal':[('desc',descendant)],'all_transports':True}
    for scope in ['exact','tree']:
        for allow in [False,True]:yield {'id':'single-%s-%s'%(scope,allow),'lists':[[(scope,allow,ad)]]}
    for block in ['exact','tree']:
        for exception in ['exact','tree']:
            for location in [ad,ok,deep]:
                for order in [False,True]:
                    lists=[[(block,False,ad)],[(exception,True,location)]]
                    if order:lists.reverse()
                    yield {'id':'overlap-%s-%s-%s-%s'%(block,exception,location,order),'lists':lists}
    for entries in [
        [('tree',False,ad),('exact',False,deep)],
        [('tree',False,ad),('tree',False,deep)],
        [('tree',False,ad),('exact',True,ok),('exact',False,deep)],
        [('tree',False,ad),('tree',True,ok),('exact',False,deep)],
        [('tree',False,ad),('tree',True,ok),('tree',True,deep)],
        [('tree',False,ad),('exact',True,ad)],
    ]:
        for reverse in [False,True]:yield {'id':'nested-%s-%s'%(repr(entries),reverse),'lists':[entries[::-1] if reverse else entries]}
    for scope in ['exact','desc','tree']:
        for allow in [[],[ad],[ok],[ad,deep]]:
            yield {'id':'personal-%s-%s'%(scope,repr(allow)),'personal':[(scope,ad),('exact',deep)],'allow':allow,'lists':[[('tree',True,ad)]]}
    # Exhaustive finite priority table; all flags, both source orders and all
    # three personal scopes. The reduced run keeps a representative subset.
    for scope in ['exact','desc','tree']:
        for flags in itertools.product([False,True],repeat=8):
            enabled,a_on,b_on,user_allow,user_block,a_allow,b_allow,reverse=flags
            if not full and sum(flags)%5:continue
            lists=[[('tree',a_allow,ad)],[('tree',b_allow,ad)]];source_enabled=[a_on,b_on]
            if reverse:lists.reverse();source_enabled.reverse()
            yield {'id':'priority-%s-%s'%(scope,''.join('1' if f else '0' for f in flags)),'enabled':enabled,'lists':lists,'source_enabled':source_enabled,'allow':[ad] if user_allow else [],'personal':[(scope,ad)] if user_block else []}
    rng=random.Random(0x4b444e53)
    for i in range(100 if full else 10):
        rules=[(rng.choice(['exact','tree']),rng.choice([False,True]),rng.choice([ad,ok,deep,'peer.'+ad])) for _ in range(8)]
        yield {'id':'seeded-overlaps-%d'%i,'lists':[rules[:4],rules[4:]],'personal':[(rng.choice(['exact','desc','tree']),rng.choice([ad,ok]))] if i%3==0 else [],'allow':[rng.choice([ad,ok,deep])] if i%4==0 else []}
    yield {'id':'eight-sources','lists':[[('tree',False,ad)] for _ in range(7)]+[[('tree',True,ok)]]}
    yield {'id':'missing-subscription','lists':[[('tree',False,ad)],[('tree',True,ok)]],'missing':[1]}
    yield {'id':'filter-off-preserves-preferences','enabled':False,'personal':[('tree',ad)],'allow':[ok],'lists':[[('tree',False,ad)]]}
    for i in range(12):yield {'id':'warm-cache-toggle-%d'%i,'lists':[[('tree',False,ad)]],'enabled':i%2==0,'allow':[ok] if i%3==0 else []}
    for i,case in enumerate([
        {}, {'lists':[[('tree',False,ad)]]}, {'lists':[[('tree',False,ad)]],'allow':[ad]},
        {'lists':[[('tree',False,ad)]],'allow':['alias.'+ZONE]},
        {'personal':[('exact','alias.'+ZONE)]}, {},
        {'lists':[[('exact',True,'alias.'+ZONE)]],'personal':[('exact','target.ads.'+ZONE)]},
        {'lists':[[('exact',False,'alias.'+ZONE)]],'allow':['target.ads.'+ZONE]},
        {'personal':[('exact','alias.'+ZONE)],'allow':['target.ads.'+ZONE]},
        {'lists':[[('exact',False,'target.ads.'+ZONE),('exact',True,'alias.'+ZONE)]]},
    ]):
        yield {'id':'cname-warm-%d'%i,'names':['alias.'+ZONE,'target.ads.'+ZONE], 'wire_names':{'alias.'+ZONE:'target.ads.'+ZONE},'all_transports':True,'probe':'alias.'+ZONE,**case}
    for i in range(5):
        yield {'id':'restart-cached-policy-%d'%i,'restart':True,'all_transports':True,'lists':[[('tree',False,ad),('exact',True,ok)]],'allow':[ad] if i%2 else []}
    yield {'id':'cname-cold-target-block','restart':True,'names':['alias.'+ZONE,'target.ads.'+ZONE],'wire_names':{'alias.'+ZONE:'target.ads.'+ZONE},'all_transports':True,'probe':'alias.'+ZONE,'lists':[[('tree',False,ad)]]}
    for text in [
        '0.0.0.0 ads.'+ZONE+' # hosts\n127.0.0.1 peer.ads.'+ZONE,
        '\ufeff[Adblock Plus 2.0]\n! comment\n||ads.'+ZONE+'^\n@@||ok.ads.'+ZONE+'^',
    ]:
        expected=[('tree',False,ad),('tree',True,ok)] if 'Adblock' in text else [('exact',False,ad),('exact',False,'peer.'+ad)]
        yield {'id':'raw-format-'+str(len(text)),'lists':[expected],'raw_text':{0:text}}
    yield {'id':'unsupported-lines-not-widened','lists':[[('exact',False,ad)]], 'raw_text':{0:'|'+ad+'|\n||other.'+ZONE+'^$third-party\n/ads.*/\n||peer.ads.'+ZONE+'/path\nfoo##.ad\n1.2.3.4 other.'+ZONE}}
    for i in range(8):
        yield {'id':'subscription-change-%d'%i,'lists':[[('tree',False,ad)]] if i%3 else [],'source_enabled':[i%2==0]}

class Lab:
    def __init__(self,args,state):
        self.args=args;self.state=state;self.engine=args.engine.resolve();self.authority=Authority()
        self.queries={};self.failures=[];self.results=[];self.child=None;self.restarts=0;self.signature=None
        env={**os.environ,'KORBEN_DNS_POLICY_LAB':str(state),'KORBEN_DNS_POLICY_ENGINE':str(self.engine)}
        self.driver=subprocess.Popen([args.driver,'--exact','filtering::tests::policy_matrix_driver','--nocapture'],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,env=env)
        self.compile({'op':'tls'})
        self.port=self.free();self.doh=self.free();self.control=self.free()
        self.config=state/'unbound.conf';self.log=(state/'unbound.log').open('w')
        self.unbound=self.engine/'.runtime/unbound/sbin'/('unbound.exe' if os.name=='nt' else 'unbound')
        self.control_bin=self.engine/'.runtime/unbound/sbin'/('unbound-control.exe' if os.name=='nt' else 'unbound-control')
        self.curl=self.engine/'tools/curl.exe' if os.name=='nt' else Path('/usr/bin/curl')
        self.engine_sha256=hashlib.sha256(self.unbound.read_bytes()).hexdigest()
        self.driver_sha256=hashlib.sha256(args.driver.read_bytes()).hexdigest()
    @staticmethod
    def free():
        with socket.socket() as s:s.bind(('127.0.0.1',0));return s.getsockname()[1]
    def compile(self,value):
        self.driver.stdin.write(json.dumps(value)+'\n');self.driver.stdin.flush()
        while True:
            line=self.driver.stdout.readline()
            if not line:raise AssertionError('Test compiler died: '+self.driver.stderr.read())
            if line.startswith('KDNS_MATRIX '):return json.loads(line.split(' ',1)[1])
    def render(self,case,names):
        sources=[];lists=[]
        for i,rules in enumerate(case.get('lists',[])):
            sources.append({'name':'Fixture %d'%i,'url':URLS[i],'enabled':case.get('source_enabled',[True]*8)[i]})
            text=case.get('raw_text',{}).get(i,'\n'.join(raw(r) for r in rules))
            lists.append({'url':URLS[i],'text':text, 'missing':i in case.get('missing',[])})
        personal=[('||'+n+'^' if s=='tree' else '*.'+n if s=='desc' else n) for s,n in case.get('personal',[])]
        return self.compile({'settings':{'enabled':case.get('enabled',True),'sources':sources,'allow':case.get('allow',[]),'block':personal},'lists':lists,'names':names,'private':case.get('private',[])})
    def apply(self,compiled,restart=False):
        def q(p):return json.dumps(str(p).replace('\\','/'))
        username='' if os.name=='nt' else __import__('pwd').getpwuid(os.getuid()).pw_name
        text=f'''server:
    interface: 127.0.0.1@{self.port}
    interface: ::1@{self.port}
    interface: 127.0.0.1@{self.doh}
    interface: ::1@{self.doh}
    https-port: {self.doh}
    http-endpoint: /dns-query
    tls-service-key: {q(self.state/'tls/server.key')}
    tls-service-pem: {q(self.state/'tls/chain.pem')}
    username: "{username}"
    chroot: ""
    directory: {q(self.state)}
    pidfile: ""
    logfile: ""
    use-syslog: no
    do-daemonize: no
    num-threads: 1
    module-config: "respip validator iterator"
    domain-insecure: "{ZONE}"
    do-not-query-localhost: no
    local-zone: "example." nodefault
    local-zone: "{ZONE}." transparent
    qname-minimisation: no
    prefetch: no
    serve-expired: no
    cache-min-ttl: 0
    val-permissive-mode: no
    access-control: 127.0.0.0/8 allow
    access-control: ::1 allow
    define-tag: "korben-dns-client"
    access-control-tag: 127.0.0.0/8 "korben-dns-client"
    access-control-tag: ::1/128 "korben-dns-client"
remote-control:
    control-enable: yes
    control-interface: 127.0.0.1
    control-port: {self.control}
    control-use-cert: no
stub-zone:
    name: "{ZONE}."
    stub-addr: 127.0.0.1@{self.authority.port}
    stub-first: no
    stub-prime: no
'''+compiled['config']
        self.config.write_text(text)
        if self.child and not restart:
            reply=self.compile({'op':'reload','previous':self.signature})
            if reply.get('error'):raise AssertionError(reply['error']+self.tail())
            self.signature=compiled['signature']
        else:
            if self.child:self.child.terminate();self.child.wait(timeout=10);self.restarts+=1
            self.signature=compiled['signature']
            self.child=subprocess.Popen([self.unbound,'-d','-c',self.config],stdout=self.log,stderr=self.log)
            end=time.monotonic()+15
            while time.monotonic()<end:
                if self.child.poll() is not None:raise AssertionError(self.tail())
                try:
                    with socket.create_connection(('127.0.0.1',self.port),timeout=.2):return
                except OSError:time.sleep(.02)
            raise AssertionError('Unbound did not start: '+self.tail())
    def tail(self):self.log.flush();return (self.state/'unbound.log').read_text(errors='replace')[-2500:]
    def query(self,name,kind=1,transport='udp4'):
        wire=question(name,kind);self.queries[transport]=self.queries.get(transport,0)+1
        if transport.startswith('doh'):
            request=self.state/'request.bin';reply=self.state/'reply.bin';request.write_bytes(wire)
            url='https://127.0.0.1:%d/dns-query'%self.doh
            command=[str(self.curl),'--disable','--fail','--silent','--show-error','--http2','--noproxy','*','--max-time','5','--cacert',str(self.state/'tls/ca.pem'),'--output',str(reply),'--write-out','%{http_version}']
            if os.name=='nt':command+=['--ssl-revoke-best-effort']
            if transport=='doh-get':url+='?dns='+base64.urlsafe_b64encode(wire).decode().rstrip('=')
            else:command+=['--header','Content-Type: application/dns-message','--data-binary','@'+str(request)]
            r=subprocess.run(command+[url],text=True,capture_output=True,timeout=8)
            if r.returncode or r.stdout.strip()!='2':raise AssertionError('DoH failed: '+r.stderr+r.stdout)
            data=reply.read_bytes()
        else:
            ipv6=transport.endswith('6');tcp=transport.startswith('tcp')
            with socket.socket(socket.AF_INET6 if ipv6 else socket.AF_INET,socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as s:
                s.settimeout(3);peer=('::1' if ipv6 else '127.0.0.1',self.port)
                if tcp:s.connect(peer);s.sendall(struct.pack('!H',len(wire))+wire);data=read_exact(s,struct.unpack('!H',read_exact(s,2))[0])
                else:s.sendto(wire,peer);data=s.recv(65535)
        if len(data)<12 or data[:2]!=wire[:2] or not(data[2]&0x80):raise AssertionError('Invalid DNS reply')
        return data[3]&15
    def run_case(self,case,index):
        names=case.get('names',NAMES);compiled=self.render(case,names)
        if 'error' in compiled:raise AssertionError(compiled['error']+' '+case['id'])
        self.apply(compiled,restart=case.get('restart',False));failures=[]
        for name,decision in zip(names,compiled['decisions']):
            expected=oracle(case,name)
            wire_expected=wire_oracle(case,name)
            actual=self.query(name)
            if decision['blocked']!=expected or actual!=(3 if wire_expected else 0):failures.append({'name':name,'transport':'udp4','expected_blocked':wire_expected,'diagnostic_expected_blocked':expected,'diagnostic':decision,'rcode':actual})
        if index%16==0 or case.get('all_transports'):
            name=case.get('probe','ads.'+ZONE);expected=wire_oracle(case,name)
            for kind in [1,28,16,65]:
                for transport in ['udp4','udp6','tcp4','tcp6']+(['doh-get','doh-post'] if index%32==0 or case.get('all_transports') else []):
                    code=self.query(name,kind,transport)
                    if code!=(3 if expected else 0):failures.append({'name':name,'kind':kind,'transport':transport,'expected_blocked':expected,'rcode':code})
        if failures:self.failures.append({'case':case,'failures':failures})
        self.results.append({'case':case['id'],'checks':len(names),'passed':not failures})
        if failures or index%100==0:print('%s %s (%d failures)'%('FAIL' if failures else 'PASS',case['id'],len(failures)),flush=True)
    def extra_checks(self):
        # Malformed settings cannot replace any last-good policy file.
        base={'id':'validation-base','personal':[('tree','ads.'+ZONE)]}
        compiled=self.render(base,NAMES);self.apply(compiled)
        before={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in (self.state/'filters').glob('*.zone')}
        for bad in ['*','*.com','ad*.example.org','/ads.*/','@@||ads.matrix.example^','||ads.matrix.example^$important','x.\nserver:','127.0.0.1','a'*64+'.example.org','.'.join(['a'*63,'b'*63,'c'*63,'d'*14,ZONE])]:
            reply=self.compile({'settings':{'enabled':True,'block':[bad]},'lists':[],'names':NAMES})
            assert reply.get('error')=='FILTER_RULE',reply
            assert before=={p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in (self.state/'filters').glob('*.zone')}
            assert self.query('ads.'+ZONE)==3
            self.results.append({'case':'reject-'+repr(bad),'checks':2,'passed':True})
        for key,values in [('block',['ads.'+ZONE]*513),('allow',['ads.'+ZONE]*513),('sources',[{'name':'list','url':u,'enabled':True} for u in URLS]+[{'name':'extra','url':'https://extra.example.org/list','enabled':True}])]:
            reply=self.compile({'settings':{'enabled':True,key:values},'lists':[],'names':NAMES})
            assert reply.get('error')=='FILTER_LIMIT',reply
            assert self.query('ads.'+ZONE)==3
            self.results.append({'case':'limit-'+key,'checks':2,'passed':True})
        # After each reload acknowledgment, concurrent new queries must all
        # observe the new policy. There is no allowed/blocked tolerance here.
        for i in range(12):
            case={'id':'concurrent-reload-%d'%i,'personal':[('tree','ads.'+ZONE)] if i%2 else [],'allow':['ok.ads.'+ZONE]}
            compiled=self.render(case,NAMES);self.apply(compiled)
            names=NAMES*8
            with ThreadPoolExecutor(max_workers=16) as pool:
                codes=list(pool.map(lambda n:self.query(n,1,'tcp4' if i%3==0 else 'udp4'),names))
            failures=[{'name':n,'rcode':c,'expected_blocked':oracle(case,n)} for n,c in zip(names,codes) if c!=(3 if oracle(case,n) else 0)]
            if failures:self.failures.append({'case':case,'failures':failures})
            self.results.append({'case':case['id'],'checks':len(names),'passed':not failures})
        print('PASS validation rejection and concurrent post-reload queries',flush=True)
        # Same effective policy: retain warmed recursive answers, including
        # aliases. Redundant exceptions and metadata must not clear the cache.
        case={'id':'metadata-cache-preserved','lists':[[('tree',False,'unrelated.'+ZONE)]],'allow':['allowed.'+ZONE]}
        compiled=self.render(case,NAMES);self.apply(compiled)
        assert self.query('alias.'+ZONE)==0
        calls=self.authority.calls;old_signature=self.signature
        case['allow'].append('redundant.allowed.'+ZONE)
        compiled=self.render(case,NAMES);self.apply(compiled)
        assert self.signature==old_signature and self.query('alias.'+ZONE)==0 and calls==self.authority.calls
        self.results.append({'case':case['id'],'checks':3,'passed':True})
        # An answer started under the old passthrough decision must not repopulate
        # the cache after a stricter policy has been acknowledged.
        slow='slowalias.'+ZONE
        compiled=self.render({'id':'old-inflight','allow':[slow]},NAMES);self.apply(compiled)
        self.authority.pending.clear();self.authority.release.clear();self.authority.delay_name=slow
        def outstanding():
            try:return self.query(slow)
            except (TimeoutError,OSError):return 'cancelled'
        with ThreadPoolExecutor(max_workers=1) as pool:
            pending=pool.submit(outstanding)
            assert self.authority.pending.wait(3),'Delayed request never reached the authority'
            compiled=self.render({'id':'stricter-inflight','personal':[('tree','ads.'+ZONE)]},NAMES)
            self.apply(compiled);self.authority.release.set()
            previous_reply=pending.result(timeout=5)
            # Let the delayed old request complete/cancel before checking
            # whether its answer repopulated the new policy's cache. The
            # concurrent-reload cases above cover queries during transitions.
            assert self.query(slow,transport='tcp4')==3
            assert self.query(slow)==3
        self.results.append({'case':'inflight-old-allow-cannot-poison-new-cache','checks':2,'old_request':previous_reply,'passed':True})
        # Entire-source budget rejection is visible, and the warning clears
        # when removing the competing source makes room for the same cache.
        sources=[{'name':'Budget %d'%i,'url':URLS[i],'enabled':True} for i in range(2)]
        compiled=self.compile({'settings':{'enabled':True,'sources':sources},'lists':[{'url':URLS[0],'text':('||a.'+ZONE+'^\n')*250000},{'url':URLS[1],'text':('||b.'+ZONE+'^\n')*250001}],'names':['a.'+ZONE,'b.'+ZONE]})
        assert compiled['view']['sources'][1]['error']=='FILTER_TOTAL',compiled.get('error')
        self.apply(compiled);assert self.query('a.'+ZONE)==3 and self.query('b.'+ZONE)==0
        compiled=self.compile({'settings':{'enabled':True,'sources':sources[1:]},'lists':[],'names':['b.'+ZONE]})
        assert compiled['view']['sources'][0]['error'] is None
        self.apply(compiled);assert self.query('b.'+ZONE)==3 and self.query('a.'+ZONE)==0
        self.results.append({'case':'budget-limit-and-recovery-500001-rules','checks':6,'passed':True})
        # A damaged on-disk copy must be visible as an unavailable source,
        # while another valid source keeps enforcing its own rules.
        corrupt=self.state/'filters'/(hashlib.sha256(URLS[1].encode()).hexdigest()+'.json')
        corrupt.write_text('{damaged cache')
        compiled=self.compile({'settings':{'enabled':True,'sources':sources},'lists':[],'names':['a.'+ZONE,'b.'+ZONE]})
        assert compiled['view']['sources'][1]['error']=='FILTER_CACHE'
        self.apply(compiled);assert self.query('a.'+ZONE)==3 and self.query('b.'+ZONE)==0
        self.results.append({'case':'damaged-cache-signalled-other-source-enforced','checks':3,'passed':True})
        print('PASS cache preservation, in-flight cancellation, 500001-rule budget and damaged-cache reporting',flush=True)
        # A genuine negative answer is not evidence that a filter matched.
        compiled=self.render({'id':'real-negative-unfiltered'},['missing.'+ZONE]);self.apply(compiled)
        assert not compiled['decisions'][0]['blocked'] and self.query('missing.'+ZONE)==3
        self.results.append({'case':'genuine-nxdomain-is-not-a-filter-match','checks':2,'passed':True})
        # Failed HTTPS refresh retains a previously valid copy; disabled
        # subscriptions never attempt the same failing download.
        failure_url='https://example.org/korben-dns-test-missing-filter.txt'
        settings={'enabled':True,'sources':[{'name':'Failed HTTPS fixture','url':failure_url,'enabled':True}]}
        payload={'settings':settings,'lists':[{'url':failure_url,'text':'||ads.'+ZONE+'^'}],'names':['ads.'+ZONE]}
        compiled=self.compile(payload);self.apply(compiled)
        before_signature=self.signature
        payload['lists']=[];payload['refresh']=True
        compiled=self.compile(payload)
        assert compiled['view']['sources'][0]['error'] is not None
        self.apply(compiled);assert self.signature==before_signature and self.query('ads.'+ZONE)==3
        self.results.append({'case':'failed-real-https-update-retains-last-good-policy','checks':3,'error':compiled['view']['sources'][0]['error'],'passed':True})
        settings['sources'][0]['enabled']=False
        compiled=self.compile({'settings':settings,'lists':[],'names':['ads.'+ZONE],'refresh':True});self.apply(compiled)
        assert self.query('ads.'+ZONE)==0
        self.results.append({'case':'disabled-source-is-not-applied-during-refresh','checks':1,'passed':True})
        if self.args.network:
            address='https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt'
            settings={'enabled':True,'sources':[{'name':'AdGuard DNS','url':address,'enabled':True}]}
            compiled=self.compile({'settings':settings,'lists':[],'names':['doubleclick.net'],'refresh':True})
            assert compiled['view']['sources'][0]['error'] is None,compiled['view']
            assert compiled['view']['sources'][0]['rules']>1000 and compiled['decisions'][0]['blocked']
            self.apply(compiled);assert self.query('doubleclick.net')==3
            self.results.append({'case':'real-official-adguard-https-download-and-dns-block','checks':3,'rules':compiled['view']['sources'][0]['rules'],'passed':True})
        print('PASS genuine negative answers, HTTPS refresh failure and subscription states',flush=True)
    def close(self):
        if self.child:self.child.terminate();self.child.wait(timeout=10)
        self.driver.stdin.close();self.driver.wait(timeout=10);self.log.close();self.authority.close()

def main():
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--driver',type=Path,required=True);p.add_argument('--engine',type=Path,required=True);p.add_argument('--evidence',type=Path,required=True);p.add_argument('--full',action='store_true');p.add_argument('--extras-only',action='store_true');p.add_argument('--network',action='store_true',help='Also require a real official AdGuard HTTPS download');a=p.parse_args()
    began=time.monotonic();lab=None
    with tempfile.TemporaryDirectory(prefix='kdm-',dir='/private/tmp' if os.sys.platform=='darwin' else None) as tmp:
        try:
            lab=Lab(a,Path(tmp))
            cases=[{'id':'debug-extra-base','personal':[('tree','ads.'+ZONE)]}] if a.extras_only else scenarios(a.full)
            for index,case in enumerate(cases):lab.run_case(case,index)
            lab.extra_checks()
            report={'version':json.loads((Path(__file__).resolve().parents[2]/'korben-dns-version.json').read_text())['version'],'platform':os.sys.platform,'engine_sha256':lab.engine_sha256,'driver_sha256':lab.driver_sha256,'cases':len(lab.results),'failed_cases':len(lab.failures),'queries':lab.queries,'seconds':round(time.monotonic()-began,2),'seed':'0x4b444e53','authority_queries':lab.authority.calls,'fixture_udp_icmp_resets':lab.authority.udp_resets,'results':lab.results,'failures':lab.failures,'scope':'Real bundled Unbound on high ports; production parser/compiler/diagnostic in a private test binary; positive-only local authoritative fixture; DNS and system trust unchanged'}
            a.evidence.parent.mkdir(parents=True,exist_ok=True);a.evidence.write_text(json.dumps(report,ensure_ascii=False,indent=2)+'\n')
            print(json.dumps({k:v for k,v in report.items() if k not in ['results','failures']}),flush=True)
            if lab.failures:raise SystemExit(1)
        except Exception:
            if lab:
                a.evidence.parent.mkdir(parents=True,exist_ok=True)
                a.evidence.with_suffix('.abort.json').write_text(json.dumps({'trace':traceback.format_exc(),'unbound_log':lab.tail(),'results':lab.results,'failures':lab.failures,'queries':lab.queries},indent=2)+'\n')
            raise
        finally:
            if lab:lab.close()

if __name__=='__main__':main()
