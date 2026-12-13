#!/usr/bin/env python3
"""Exercise native trust evaluation without adding a trusted certificate."""
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile

PROJECT = Path(__file__).resolve().parents[1]

def stores():
    result=[]
    for args in [[], ['-d']]:
        p=subprocess.run(['/usr/bin/security','dump-trust-settings',*args],capture_output=True)
        result.append((p.returncode,hashlib.sha256(p.stdout+p.stderr).hexdigest()))
    return result

def main():
    before=stores()
    executable=PROJECT/'target/trust-checks'
    subprocess.run(['swiftc','-parse-as-library','-O','-target','arm64-apple-macosx26.0','-module-cache-path',str(PROJECT/'target/swift-module-cache'),str(PROJECT/'app/Localization.swift'),str(PROJECT/'app/DoHTrust.swift'),str(PROJECT/'scripts/trust_checks.swift'),'-o',str(executable),'-framework','Security'],check=True)
    with tempfile.TemporaryDirectory(prefix='dns-trust-check-',dir='/private/tmp') as folder:
        states=[Path(folder)/'first',Path(folder)/'other']
        for state in states:
            subprocess.run([str(PROJECT/'target/debug/dns-personnel'),'tls-prepare','--project',str(PROJECT),'--state',str(state)],check=True,stdout=subprocess.DEVNULL)
            text=subprocess.check_output(['/usr/bin/openssl','x509','-in',str(state/'tls/ca.pem'),'-text','-noout'],text=True)
            assert 'Name Constraints: critical' in text and 'DNS:localhost' in text and '127.0.0.1' in text and '0:0:0:0:0:0:0:1' in text, text
            assert (state/'tls/schema-version').read_text()=='2\n'
            assert not (state/'tls/issuer').exists()
        output=subprocess.check_output([str(executable),str(states[0]/'tls/ca.pem'),str(states[0]/'tls/server.pem'),str(states[1]/'tls/ca.pem')],text=True)
        result=json.loads(output)
    assert stores()==before,'Trust settings changed during read-only tests'
    result['user_and_admin_trust_settings_unchanged']=True
    result['critical_x509_name_constraints_present']=True
    path=PROJECT/'evidence/trust-integration.json'
    path.parent.mkdir(exist_ok=True)
    path.write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(result,indent=2))

if __name__=='__main__':main()
