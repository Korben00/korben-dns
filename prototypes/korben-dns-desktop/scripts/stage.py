#!/usr/bin/env python3
"""Stage the runtime payload, not development headers/static libraries."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from third_party import collect

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from korben_dns_version import check_versions
import unbound_patches

def main():
 release=check_versions()
 p=argparse.ArgumentParser();p.add_argument('--source',type=Path,required=True);p.add_argument('--controller',type=Path,required=True);p.add_argument('--output',type=Path,required=True);p.add_argument('--windows',action='store_true');p.add_argument('--target');a=p.parse_args()
 suffix='.exe' if a.windows else ''
 provenance=json.loads((a.source/'provenance.json').read_text())
 unbound_patches.verify_runtime(provenance['unbound'],a.source/'.runtime/unbound/sbin',suffix)
 if a.output.exists():shutil.rmtree(a.output)
 a.output.mkdir(parents=True)
 suffix='.exe' if a.windows else ''
 files=[('.runtime/unbound/sbin/'+name+suffix) for name in ['unbound','unbound-control','unbound-checkconf']]
 files+=['.runtime/ldns/bin/ldns-verify-zone'+suffix,'tools/openssl'+suffix,'helpers/network.py','helpers/network.ps1','resources/root.ds','provenance.json']
 if a.windows:files+=['tools/curl.exe','resources/ca-bundle.pem']
 for name in files:
  source=Path(__file__).resolve().parents[1]/name if name.startswith('helpers/') else a.source/name
  if not source.is_file() or source.is_symlink():raise RuntimeError('Missing regular runtime file: '+str(source))
  dest=a.output/name;dest.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(source,dest)
 dest=a.output/'bin'/('dns-personnel'+suffix);dest.parent.mkdir();shutil.copy2(a.controller,dest);os.chmod(dest,0o755)
 strip=shutil.which('x86_64-w64-mingw32-strip') if a.windows else (shutil.which('llvm-strip') or shutil.which('strip'))
 if strip:
  for f in a.output.rglob('*'):
   if f.is_file() and (f.suffix=='.exe' or f.parent.name in ['bin','sbin','tools']):subprocess.run([strip,'--strip-unneeded',str(f)],check=True)
 if not a.windows:
  patcher=shutil.which('patchelf')
  if not patcher:raise RuntimeError('patchelf is required to remove build-directory runtime search paths')
  for f in a.output.rglob('*'):
   if f.is_file() and f.parent.name in ['bin','sbin','tools']:subprocess.run([patcher,'--remove-rpath',str(f)],check=True)
 if (a.source/'licenses').exists():shutil.copytree(a.source/'licenses',a.output/'licenses')
 (a.output/'licenses').mkdir(exist_ok=True)
 shutil.copytree(unbound_patches.PATCHES,a.output/'licenses/Unbound-patches')
 for name in ['LICENSE','NOTICE','LICENSING.md']:
  shutil.copy2(Path(__file__).resolve().parents[1]/name,a.output/'licenses'/('KORBEN-DNS-'+name))
 target=a.target or ('x86_64-pc-windows-gnu' if a.windows else next(line.split(': ',1)[1] for line in subprocess.check_output(['rustc','-vV'],text=True).splitlines() if line.startswith('host: ')))
 spec=importlib.util.spec_from_file_location('korben_build_bridge',Path(__file__).resolve().parents[2]/'shared/relay-bridge/build.py')
 bridge_builder=importlib.util.module_from_spec(spec);spec.loader.exec_module(bridge_builder)
 bridge_builder.build(a.output/'tools'/('korben-dns-bridge'+suffix),a.output/'licenses',
                      'windows' if a.windows else 'linux',target.split('-',1)[0])
 collect(a.output/'licenses/rust.txt',target)
 manifest={str(f.relative_to(a.output)).replace(os.sep,'/'):{'sha256':hashlib.sha256(f.read_bytes()).hexdigest(),'size':f.stat().st_size} for f in sorted(a.output.rglob('*')) if f.is_file()}
 (a.output/'manifest.json').write_text(json.dumps({'format':1,'version':release['version'],'files':manifest},indent=2)+'\n')
 print(json.dumps({'payload':str(a.output),'files':len(manifest),'bytes':sum(v['size'] for v in manifest.values())}))
if __name__=='__main__':main()
