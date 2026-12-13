#!/usr/bin/env python3
"""Client of the service's local control channel for the test scripts.
IPC v2 (core/src/ipc.rs): the capability never crosses the socket; both ends
prove it with HMAC-SHA256 over fresh nonces, the service first, so a port
bound by another local account gets no credential and no trust."""
import hmac
import json
import secrets
import socket
import struct
from pathlib import Path

SERVER=b'korben-dns ipc v2 server';CLIENT=b'korben-dns ipc v2 client'
def rpc(hint,request,timeout=40):
    endpoint=json.loads(Path(hint).read_text());host,port=endpoint['address'].rsplit(':',1);key=endpoint['token'].encode()
    assert host=='127.0.0.1' and len(key)==64,'Invalid control hint'
    with socket.create_connection((host,int(port)),timeout=timeout) as s:
        def read(n):
            out=b''
            while len(out)<n:
                block=s.recv(n-len(out))
                if not block:raise AssertionError('Control stream closed')
                out+=block
            return out
        def frame(limit):
            n=struct.unpack('!I',read(4))[0];assert n<=limit,'Oversized reply';return json.loads(read(n))
        def send(value):
            data=json.dumps(value).encode();s.sendall(struct.pack('!I',len(data))+data)
        client=secrets.token_hex(32);send({'client':client});challenge=frame(1024);nonces=(client+str(challenge.get('server',''))).encode()
        assert len(challenge.get('server',''))==64 and hmac.compare_digest(str(challenge.get('proof','')),hmac.new(key,SERVER+nonces,'sha256').hexdigest()),'Service did not prove its identity'
        send({'proof':hmac.new(key,CLIENT+nonces,'sha256').hexdigest(),'request':request});value=frame(262144)
        if 'error' in value:raise AssertionError(value['error'])
        return value
if __name__=='__main__':
    import os,sys
    hint=sys.argv[1] if len(sys.argv)>1 else f'/run/korben-dns/control-{os.getuid()}.json'
    value=rpc(hint,{'op':'inspect'});status=value.get('status',{})
    print(json.dumps({'keys':sorted(value)[:10],'running':status.get('running'),'phase':status.get('phase')}))
