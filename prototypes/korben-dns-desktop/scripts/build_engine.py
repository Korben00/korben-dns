#!/usr/bin/env python3
"""Reproducible private DNS toolchain; run on Linux (native or MinGW cross build)."""
import argparse
import hashlib
import html
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile
import urllib.request
import sys

PROJECT = Path(__file__).resolve().parents[1]
MAC = PROJECT.parent / 'dns-personnel-macos'
sys.path.insert(0, str(PROJECT.parent))
import release_signatures
import unbound_patches
SOURCES = {
 'openssl': ('3.5.9', 'https://github.com/openssl/openssl/releases/download/openssl-3.5.9/openssl-3.5.9.tar.gz', '603f5602e2eef00d77fbd429d34dcd5822bb301757a1bc9cdb24c670f1eb859a'),
 'event': ('2.1.13-stable', 'https://github.com/libevent/libevent/releases/download/release-2.1.13-stable/libevent-2.1.13-stable.tar.gz', 'f7e9383b8c0baa81b687e5b5eecc01beefaf1b19b64151d95ed61647fe7a315c'),
 'http2': ('1.70.0', 'https://github.com/nghttp2/nghttp2/releases/download/v1.70.0/nghttp2-1.70.0.tar.gz', 'aa317e2cf9dca6afa0aed68f8fad6ff303ec6982e25a78c75c0b65e2b9b3ded5'),
}

def extract(tar, directory):
    if hasattr(tarfile, 'data_filter'):
        tar.extractall(directory, filter='data'); return
    # Debian 12's Python 3.11.2 has no extraction filters. Perform containment
    # and file-type checks before EACH extraction, including existing symlinks.
    base=directory.resolve()
    for member in tar:
        path=(base/member.name).resolve()
        if not path.is_relative_to(base) or not (member.isfile() or member.isdir() or member.issym() or member.islnk()): raise RuntimeError('Unsafe archive member')
        if member.issym() or member.islnk():
            link=((path.parent if member.issym() else base)/member.linkname).resolve()
            if not link.is_relative_to(base): raise RuntimeError('Unsafe archive link')
        member.uid=os.getuid();member.gid=os.getgid();member.uname=member.gname='';member.mode &= 0o777
        tar.extract(member,directory)

def fetch(url, path, digest=None, reuse=True):
    # Archives are pinned. A cached copy counts only if it matches; a download
    # is checked in memory and written only then, so a bad copy never sticks.
    # Without reuse, no copy is read: the file is always downloaded.
    if digest is None and path.name.endswith('.tar.gz'): raise RuntimeError('Unpinned archive: '+path.name)
    def pinned(data): return digest is None or hashlib.sha256(data).hexdigest() == digest
    for cached in (path, MAC/'vendor-build/portable'/path.name, MAC/'vendor-build'/path.name):
        data = cached.read_bytes() if reuse and cached.is_file() else None
        if data is not None and pinned(data):
            if cached != path: path.write_bytes(data)
            return path
    with urllib.request.urlopen(url, timeout=90) as response:
        if not response.geturl().startswith('https://'): raise RuntimeError('HTTPS redirect required')
        data = response.read(96*1024*1024+1)
    if len(data) > 96*1024*1024: raise RuntimeError('Download too large')
    if not pinned(data): raise RuntimeError('Source checksum mismatch: '+path.name)
    path.write_bytes(data)
    return path

def curl_key(folder):
    # Downloaded at each build, like the NLnet Labs key read from its page.
    return fetch('https://daniel.haxx.se/mykey.asc', folder/'curl-key.asc', reuse=False)

def main():
    parser=argparse.ArgumentParser(); parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--target', choices=['linux','windows'], default='linux'); parser.add_argument('--jobs', default='4')
    parser.add_argument('--arch',choices=['native','x86_64'],default='native');parser.add_argument('--sysroot',type=Path);parser.add_argument('--cc',type=Path)
    args=parser.parse_args(); work=args.work.resolve(); work.mkdir(parents=True,exist_ok=True)
    cache=work/'archives'; cache.mkdir(exist_ok=True); sources=work/'sources'; sources.mkdir(exist_ok=True)
    engine=work/'stage/engine'; engine.mkdir(parents=True,exist_ok=True)
    deps=work/'deps'; deps.mkdir(exist_ok=True); logs=work/'logs'; logs.mkdir(exist_ok=True)
    windows=args.target=='windows'; host='x86_64-w64-mingw32'; suffix='.exe' if windows else ''
    linux_cross=not windows and args.arch=='x86_64' and os.uname().machine!='x86_64'
    env=os.environ.copy(); env['CFLAGS']='-O2'; env['CXXFLAGS']='-O2'
    if windows:
        env.update(CC=host+'-gcc',CXX=host+'-g++',AR=host+'-ar',RANLIB=host+'-ranlib',WINDRES=host+'-windres',CPPFLAGS='-DNGHTTP2_STATICLIB -DEVENT_STATIC_LINKING')
    if linux_cross:
        if not args.cc or not args.sysroot: raise RuntimeError('Cross compilation requires a compiler and sysroot')
        env.update(CC=str(args.cc),AR='llvm-ar',RANLIB='llvm-ranlib',LDFLAGS='')
    records={}
    def build(name, archive, prefix, configure, install=['make','install'], extra=None):
        stamp=prefix/'build.json'; record={'archive_sha256':hashlib.sha256(archive.read_bytes()).hexdigest(),'target':args.target,'arch':args.arch,'configure':configure}
        if name=='unbound': record['patches']=unbound_patches.records()
        records[name]=record
        if stamp.exists():
            saved=json.loads(stamp.read_text())
            inputs={key:value for key,value in saved.items() if key!='binaries'}
            if inputs==record:
                if name=='unbound':
                    unbound_patches.verify_runtime(saved,prefix/'sbin',suffix)
                    records[name]=saved
                print('Reusing',name,flush=True);return
        directory=sources/name
        if directory.exists(): shutil.rmtree(directory)
        directory.mkdir()
        with tarfile.open(archive) as tar: extract(tar,directory)
        source=next(p for p in directory.iterdir() if p.is_dir())
        unbound_patches.apply(name,source)
        prefix.mkdir(parents=True,exist_ok=True)
        with (logs/(name+'.log')).open('w') as log:
            commands=[configure,['make','-j'+args.jobs],install]
            if name=='unbound' and windows: commands=[configure,['make','-j'+args.jobs,'unbound.exe','unbound-checkconf.exe','unbound-control.exe']]
            if name=='ldns' and windows: commands=[configure,['make','setup-builddir'],['make','-j'+args.jobs,'libldns.la','examples/ldns-verify-zone.lo']]
            for command in commands:
                subprocess.run(command,cwd=source,env={**env,**(extra or {})},stdout=log,stderr=log,check=True,timeout=1800)
        if name=='unbound' and windows:
            (prefix/'sbin').mkdir(exist_ok=True)
            for binary in ['unbound.exe','unbound-checkconf.exe','unbound-control.exe']: shutil.copy2(source/binary,prefix/'sbin'/binary)
        if name=='ldns' and windows:
            (prefix/'bin').mkdir(exist_ok=True)
            # Link the one required offline verifier. libtool's Windows linktest
            # reorders OpenSSL after Winsock, which breaks static dependencies.
            subprocess.run([host+'-gcc','-static','-static-libgcc','-o',str(prefix/'bin/ldns-verify-zone.exe'),str(source/'examples/ldns-verify-zone.o'),str(source/'.libs/libldns.a'),'-L'+str(deps/'openssl/lib'),'-lcrypto','-lssl','-lws2_32','-lcrypt32','-lbcrypt','-lgdi32'],check=True,timeout=120)
        license=next((f for f in [source/'LICENSE.txt',source/'LICENSE',source/'COPYING'] if f.exists()),None)
        if license: (engine/'licenses').mkdir(exist_ok=True);shutil.copy2(license,engine/'licenses'/(name+'.txt'))
        if name=='unbound':record['binaries']=unbound_patches.binary_records(prefix/'sbin',suffix)
        stamp.write_text(json.dumps(record,indent=2)+'\n'); print('Built',name,flush=True)
    for name,(version,url,digest) in SOURCES.items():
        archive=fetch(url,cache/url.rsplit('/',1)[1],digest); prefix=deps/name
        if name=='openssl':
            target='mingw64' if windows else ('linux-x86_64' if linux_cross else ('linux-aarch64' if os.uname().machine=='aarch64' else 'linux-x86_64'))
            configure=['./Configure',target,'no-shared','no-module','no-tests','--prefix='+str(prefix),'--libdir=lib']
            extra={'CROSS_COMPILE':host+'-','CC':'gcc','AR':'ar','RANLIB':'ranlib','WINDRES':'windres'} if windows else {}
            build(name,archive,prefix,configure,['make','install_sw'],extra)
        else:
            configure=['./configure','--prefix='+str(prefix),'--disable-shared','--enable-static']
            if windows: configure+=['--host='+host]
            if linux_cross:configure+=['--host=x86_64-linux-gnu','--build=aarch64-linux-gnu']
            configure+=['--disable-openssl','--disable-samples','--disable-libevent-regress'] if name=='event' else ['--enable-lib-only']
            build(name,archive,prefix,configure)
    # NLnet Labs archives: pinned SHA-256, then a detached signature by the reviewed full fingerprint.
    with tempfile.TemporaryDirectory(prefix='korben-signatures-') as folder:
        home=Path(folder); os.chmod(home,0o700)
        with urllib.request.urlopen('https://www.nlnetlabs.nl/signing-keys/',timeout=45) as r: page=r.read(1024*1024).decode()
        match=re.search(r'-----BEGIN PGP PUBLIC KEY BLOCK-----.*?-----END PGP PUBLIC KEY BLOCK-----',html.unescape(re.sub('<[^>]+>','',page)),re.S)
        if not match: raise RuntimeError('Release signing key missing')
        key=home/'release.asc';key.write_text(match.group(0)+'\n')
        gpg=['gpg','--batch','--homedir',str(home)]
        subprocess.run(gpg+['--import',str(key)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        for name,(version,digest) in release_signatures.NLNET_LABS_RELEASES.items():
            url=f'https://www.nlnetlabs.nl/downloads/{name}/{name}-{version}.tar.gz'
            archive=fetch(url,cache/url.rsplit('/',1)[1],digest); signature=fetch(url+'.asc',cache/(archive.name+'.asc'))
            release_signatures.verify(gpg,signature,archive,release_signatures.NLNET_LABS_KEY)
            prefix=engine/'.runtime'/name
            configure=['./configure','--prefix='+str(prefix),'--with-ssl='+str(deps/'openssl'),'--disable-shared','--enable-static']
            if windows: configure+=['--host='+host]
            if linux_cross:configure+=['--host=x86_64-linux-gnu','--build=aarch64-linux-gnu']
            if name=='unbound':
                # Windows control tubes use WSA events. Upstream's libevent
                # adapter cannot register them (ub_winsock_register_wsaevent
                # returns NULL); use the native Winsock event implementation.
                configure+=['--with-libevent='+('no' if windows else str(deps/'event')),'--with-libnghttp2='+str(deps/'http2'),'--without-pyunbound','--without-pythonmodule']
            else: configure+=['--with-examples','--disable-dane']
            extra={'LDFLAGS': '-static -static-libgcc' if windows else env.get('LDFLAGS',''), 'LIBS':'-lws2_32 -lcrypt32 -lbcrypt -liphlpapi' if windows else ''}
            if not windows and name=='unbound':
                # Avoid GLIBC_2.36 arc4random* symbols so Linux packages stay
                # compatible with glibc 2.34/2.35 (Ubuntu 22.04 LTS, RHEL/Rocky 9).
                extra.update(
                    ac_cv_func_arc4random='no',
                    ac_cv_func_arc4random_uniform='no',
                    ac_cv_func_arc4random_buf='no',
                    ac_cv_func_arc4random_addrandom='no',
                )
            build(name,archive,prefix,configure,extra=extra)
    if windows:
        version,digest=release_signatures.CURL_RELEASE;url=f'https://curl.se/download/curl-{version}.tar.gz'
        archive=fetch(url,cache/url.rsplit('/',1)[1],digest);signature=fetch(url+'.asc',cache/(archive.name+'.asc'))
        with tempfile.TemporaryDirectory(prefix='korben-curl-signatures-') as folder:
            home=Path(folder);os.chmod(home,0o700);key=curl_key(home)
            gpg=['gpg','--batch','--homedir',str(home)]
            subprocess.run(gpg+['--import',str(key)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            release_signatures.verify(gpg,signature,archive,release_signatures.CURL_KEY)
        prefix=deps/'curl'
        configure=['./configure','--host='+host,'--prefix='+str(prefix),'--disable-shared','--enable-static','--with-schannel','--without-openssl','--without-zlib','--without-brotli','--without-zstd','--without-libpsl','--without-libidn2','--without-libssh2','--disable-ldap','--disable-ldaps','--disable-manual','--disable-docs','--with-nghttp2='+str(deps/'http2')]
        build('curl',archive,prefix,configure,extra={'LDFLAGS':'-static -static-libgcc'})
    (engine/'tools').mkdir(exist_ok=True)
    shutil.copy2(deps/'openssl/bin'/('openssl'+suffix),engine/'tools'/('openssl'+suffix))
    if windows: shutil.copy2(deps/'curl/bin/curl.exe',engine/'tools/curl.exe')
    for name in ['helpers','resources']:
        (engine/name).mkdir(exist_ok=True)
    for path in (PROJECT/'helpers').iterdir():
        if path.is_file(): shutil.copy2(path,engine/'helpers'/path.name)
    shutil.copy2(MAC/'resources/root.ds',engine/'resources/root.ds')
    if windows:
        ca_src = Path('/etc/ssl/certs/ca-certificates.crt')
        ca_data = ca_src.read_bytes()
        if b'-----BEGIN CERTIFICATE-----' not in ca_data:
            raise RuntimeError('System CA bundle missing or invalid: ' + str(ca_src))
        (engine/'resources/ca-bundle.pem').write_bytes(ca_data)
    (engine/'provenance.json').write_text(json.dumps(records,indent=2)+'\n')
    print(engine,flush=True)

if __name__=='__main__': main()
