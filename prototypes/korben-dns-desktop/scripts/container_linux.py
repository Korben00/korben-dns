#!/usr/bin/env python3
"""Read-only source mount -> isolated native architecture build tree."""
import os
from pathlib import Path
import shutil
import subprocess

original=Path('/work/prototypes');root=Path('/build/source');root.mkdir(parents=True,exist_ok=True)
project=root/'korben-dns-desktop';mac=root/'dns-personnel-macos'
shutil.copytree(original/project.name,project,dirs_exist_ok=True,ignore=shutil.ignore_patterns('target','stage','dist','evidence','node_modules','.git','gen'))
for name in ['korben_dns_version.py','korben-dns-version.json','unbound_patches.py','release_signatures.py']:
 shutil.copy2(original/name,root/name)
shutil.copytree(original/'shared',root/'shared',dirs_exist_ok=True)
mac.mkdir(parents=True,exist_ok=True)
for name in ['Cargo.toml','Cargo.lock','LICENSE','NOTICE','LICENSING.md']:
 shutil.copy2(original/mac.name/name,mac/name)
shutil.copytree(original/mac.name/'licenses',mac/'licenses',dirs_exist_ok=True)
for name in ['src','resources']:
 shutil.copytree(original/mac.name/name,mac/name,dirs_exist_ok=True)
if not (mac/'vendor-build').exists():
 (mac/'vendor-build/portable').mkdir(parents=True)
 for folder in ['', 'portable']:
  for file in (original/mac.name/'vendor-build'/folder).glob('*'):
   if file.is_file() and (file.name.endswith('.tar.gz') or file.name.endswith('.asc')):shutil.copy2(file,mac/'vendor-build'/folder/file.name)
# The image has no Tauri CLI: install it from the mounted lockfile; npm ci checks its integrity.
tauri=Path('/opt/tauri');tauri.mkdir(parents=True,exist_ok=True)
for name in ['package.json','package-lock.json']:
 shutil.copy2(project/name,tauri/name)
env={**os.environ,'CARGO_TARGET_DIR':'/build/target','CARGO_BUILD_JOBS':'3','PATH':'/opt/tauri/node_modules/.bin:'+os.environ['PATH']}
commands=[['npm','ci','--prefix',str(tauri),'--ignore-scripts'],['python3','scripts/build_engine.py','--work','/build/native'],['cargo','build','--release','--locked','-p','korben-dns-core'],['python3','scripts/stage.py','--source','/build/native/stage/engine','--controller','/build/target/release/dns-personnel','--output',str(project/'stage/engine')],['tauri','build','--ci','--bundles','deb,rpm']]
for command in commands:subprocess.run(command,cwd=project,env=env,check=True)
