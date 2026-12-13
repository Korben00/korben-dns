#!/usr/bin/env python3
"""Build a complete installer on Linux; never install or change the host DNS."""
import argparse
import os
from pathlib import Path
import subprocess
import sys

PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT.parent))
from korben_dns_version import check_versions
from private_dirs import UnsafeDirectory, private_dir

def main():
    check_versions()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--target', choices=['linux', 'windows'], required=True)
    parser.add_argument('--work', type=Path, required=True, help='private build directory, created with mode 0700 when missing')
    parser.add_argument('--jobs', type=int, default=4)
    args = parser.parse_args()
    if os.uname().sysname != 'Linux':
        parser.error('Run this build on Linux (native Linux or a disposable build VM).')
    target = 'x86_64-pc-windows-gnu' if args.target == 'windows' else None
    try:
        work = private_dir(args.work, create=True)
    except UnsafeDirectory as error:
        parser.error('--work: ' + str(error))
    env = dict(os.environ, CARGO_TARGET_DIR=str(work / 'cargo'), CARGO_BUILD_JOBS=str(args.jobs))
    env['PATH'] = str(PROJECT / 'node_modules/.bin') + os.pathsep + env.get('PATH', '')
    def run(*command):
        subprocess.run(command, cwd=PROJECT, env=env, check=True)
    run('npm', 'ci', '--ignore-scripts')
    run('cargo', 'fetch', '--locked')
    run('python3', 'scripts/build_engine.py', '--target', args.target, '--work', str(work / 'engine'), '--jobs', str(args.jobs))
    flags = ['--target', target] if target else []
    if target:
        run('rustup', 'target', 'add', target)
    run('cargo', 'build', '--release', '--locked', *flags, '-p', 'korben-dns-core')
    controller = work / 'cargo'
    if target:
        controller /= target
    controller /= 'release/dns-personnel' + ('.exe' if target else '')
    run('python3', 'scripts/stage.py', '--source', str(work / 'engine/stage/engine'), '--controller', str(controller), '--output', str(PROJECT / 'stage/engine'), *(['--windows'] if target else []))
    run('tauri', 'build', '--ci', '--config', 'src-tauri/tauri.' + args.target + '.conf.json', *flags, '--bundles', 'nsis' if target else 'deb,rpm')

if __name__ == '__main__':
    main()
