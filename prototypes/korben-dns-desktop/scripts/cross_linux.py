#!/usr/bin/env python3
"""Compile Linux x86-64 natively on ARM using a Debian 12 sysroot."""
import argparse
import itertools
import os
from pathlib import Path
import shlex
import shutil
import stat
import subprocess
import sys

def absolute(value):return Path(os.path.abspath(value))

parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--sysroot',type=absolute,required=True,help='Debian 12 amd64 sysroot prepared beforehand, mode 0700; its absolute symlinks are made relative in place')
parser.add_argument('--work',type=absolute,required=True,help='private build directory, created with mode 0700 when missing')
args=parser.parse_args()
original=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(original.parent))
from korben_dns_version import check_versions
from private_dirs import UnsafeDirectory,private_dir
check_versions()
# Physical paths, compared before anything is created: the symlink rewrite and
# the copies below must reach neither the home folder, the sources nor each other.
try:home=Path.home().resolve();paths={'--sysroot':args.sysroot.resolve(),'--work':args.work.resolve(),'the source tree':original.parent}
except (OSError,RuntimeError) as error:parser.error(str(error))
for option in ['--sysroot','--work']:
 if home.is_relative_to(paths[option]):parser.error(option+' must not be or contain the home directory: '+str(paths[option]))
for (a,x),(b,y) in itertools.combinations(paths.items(),2):
 if x.is_relative_to(y) or y.is_relative_to(x):parser.error(a+' and '+b+' must not overlap: '+str(x)+', '+str(y))
def checked(option,path,**options):
 try:return private_dir(path,**options)
 except UnsafeDirectory as error:parser.error(option+': '+str(error))
# Owner-only root: no other account reaches the entries rewritten below.
sysroot=checked('--sysroot',args.sysroot,owner_only=True)
for name,kind in [('etc/debian_version',stat.S_ISREG),('usr/include',stat.S_ISDIR),('usr/lib/x86_64-linux-gnu',stat.S_ISDIR)]:
 try:found=kind(os.lstat(sysroot/name).st_mode)
 except OSError:found=False
 if not found:parser.error('--sysroot is not a Debian amd64 sysroot, '+name+' is missing: '+str(sysroot))
work=checked('--work',args.work,create=True)
root=work/'source';root.mkdir(parents=True,exist_ok=True)
project=root/original.name;mac=root/'dns-personnel-macos'
# Container exports may contain absolute linker/library symlinks. Keep them
# inside this isolated sysroot instead of resolving against the ARM build host.
for entry in sysroot.rglob('*'):
 if entry.is_symlink():
  target=entry.readlink()
  if target.is_absolute():
   entry.unlink();entry.symlink_to(os.path.relpath(sysroot/str(target).lstrip('/'),entry.parent))
shutil.copytree(original,project,dirs_exist_ok=True,ignore=shutil.ignore_patterns('target','stage','dist','evidence','node_modules','.git','gen','__pycache__'))
for name in ['src','resources']:
 shutil.copytree(original.parent/mac.name/name,mac/name,dirs_exist_ok=True)
for name in ['korben_dns_version.py','korben-dns-version.json','unbound_patches.py','release_signatures.py']:
 shutil.copy2(original.parent/name,root/name)
shutil.copytree(original.parent/'shared',root/'shared',dirs_exist_ok=True)
for name in ['Cargo.toml','Cargo.lock','LICENSE','NOTICE','LICENSING.md']:
 shutil.copy2(original.parent/mac.name/name,mac/name)
shutil.copytree(original.parent/mac.name/'licenses',mac/'licenses',dirs_exist_ok=True)
if not (mac/'vendor-build').exists():
 (mac/'vendor-build/portable').mkdir(parents=True)
 for folder in ['', 'portable']:
  for f in (original.parent/mac.name/'vendor-build'/folder).glob('*'):
   if f.is_file() and (f.name.endswith('.tar.gz') or f.name.endswith('.asc')):shutil.copy2(f,mac/'vendor-build'/folder/f.name)
# Tauri CLI from the project lockfile, outside the source tree; npm ci checks its integrity.
tauri=work/'tauri';tauri.mkdir(exist_ok=True)
for name in ['package.json','package-lock.json']:
 shutil.copy2(project/name,tauri/name)
compiler=work/'cc'
compiler.write_text('#!/bin/sh\nexec /usr/bin/clang --target=x86_64-linux-gnu '+shlex.quote('--sysroot='+str(sysroot))+' '+shlex.quote('--gcc-toolchain='+str(sysroot/'usr'))+' -fuse-ld=lld "$@"\n');compiler.chmod(0o755)
env={**os.environ,'PATH':str(Path.home()/'.cargo/bin')+':'+str(tauri/'node_modules/.bin')+':'+os.environ['PATH'],'CARGO_TARGET_DIR':str(work/'target'),'CARGO_BUILD_JOBS':'3','CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER':str(compiler),'CC_x86_64_unknown_linux_gnu':str(compiler),'AR_x86_64_unknown_linux_gnu':'llvm-ar','PKG_CONFIG_ALLOW_CROSS':'1','PKG_CONFIG_SYSROOT_DIR':str(sysroot),'PKG_CONFIG_LIBDIR':str(sysroot/'usr/lib/x86_64-linux-gnu/pkgconfig')+':'+str(sysroot/'usr/share/pkgconfig')}
commands=[['npm','ci','--prefix',str(tauri),'--ignore-scripts'],['rustup','target','add','x86_64-unknown-linux-gnu'],['python3','scripts/build_engine.py','--work',str(work/'native'),'--arch','x86_64','--sysroot',str(sysroot),'--cc',str(compiler)],['cargo','build','--release','--locked','--target','x86_64-unknown-linux-gnu','-p','korben-dns-core'],['python3','scripts/stage.py','--source',str(work/'native/stage/engine'),'--controller',str(work/'target/x86_64-unknown-linux-gnu/release/dns-personnel'),'--target','x86_64-unknown-linux-gnu','--output',str(project/'stage/engine')],['tauri','build','--ci','--target','x86_64-unknown-linux-gnu','--bundles','deb,rpm']]
for command in commands:subprocess.run(command,cwd=project,env=env,check=True)
