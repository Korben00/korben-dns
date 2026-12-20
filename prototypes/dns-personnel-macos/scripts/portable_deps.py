#!/usr/bin/env python3
"""Private static macOS 26 dependencies, without embedded home directories.

Builds use anonymous /private/tmp sources and neutral prefixes staged with
DESTDIR. Nothing is installed in /usr/local or Homebrew. bootstrap.py shares
these helpers for the final Unbound and ldns tools.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import tarfile
import tempfile
import urllib.request

PROJECT = Path(__file__).resolve().parents[1]
TARGET = '26.0'
NEUTRAL_PREFIX = Path('/usr/local/korben-dns')
BUILD_POLICY = 2
# Official release archive pins retained from the reviewed previous build.
SOURCES = {
    'openssl': ('3.5.9', 'https://github.com/openssl/openssl/releases/download/openssl-3.5.9/openssl-3.5.9.tar.gz', '603f5602e2eef00d77fbd429d34dcd5822bb301757a1bc9cdb24c670f1eb859a'),
    'event': ('2.1.13-stable', 'https://github.com/libevent/libevent/releases/download/release-2.1.13-stable/libevent-2.1.13-stable.tar.gz', 'f7e9383b8c0baa81b687e5b5eecc01beefaf1b19b64151d95ed61647fe7a315c'),
    'http2': ('1.70.0', 'https://github.com/nghttp2/nghttp2/releases/download/v1.70.0/nghttp2-1.70.0.tar.gz', 'aa317e2cf9dca6afa0aed68f8fad6ff303ec6982e25a78c75c0b65e2b9b3ded5'),
}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def anonymous_workspace(path):
    path = path.resolve()
    if not path.is_relative_to(Path('/private/tmp')):
        raise RuntimeError('Native compilation requires an anonymous /private/tmp workspace')
    if '/Users/' in str(path) or 'Dropbox' in str(path):
        raise RuntimeError('Personal native build path refused')
    path.mkdir(parents=True, exist_ok=True)
    return path


def default_target(arch):
    return '14.0' if arch == 'x86_64' else TARGET


def runtime_dir(project, arch='arm64'):
    return project / ('.runtime' if arch == 'arm64' else f'.runtime-{arch}')


def environment(work, arch='arm64', target=None):
    if platform.system() != 'Darwin':
        raise RuntimeError('This builder runs on macOS only')
    if arch not in ('arm64', 'x86_64'):
        raise RuntimeError(f'Unsupported macOS architecture: {arch}')
    target = target or default_target(arch)
    env = os.environ.copy()
    for key in ('CPATH', 'C_INCLUDE_PATH', 'CPLUS_INCLUDE_PATH', 'LIBRARY_PATH', 'PKG_CONFIG_PATH'):
        env.pop(key, None)
    env.update(MACOSX_DEPLOYMENT_TARGET=target, CC='/usr/bin/clang', CXX='/usr/bin/clang++',
               AR='/usr/bin/ar', RANLIB='/usr/bin/ranlib')
    flags = (f'-O2 -arch {arch} -mmacosx-version-min={target} '
             f'-ffile-prefix-map={work}=/usr/src/korben-dns '
             f'-fdebug-prefix-map={work}=/usr/src/korben-dns')
    env['CFLAGS'] = env['CXXFLAGS'] = flags
    env['LDFLAGS'] = f'-arch {arch} -mmacosx-version-min={target}'
    env['PKG_CONFIG_SYSROOT_DIR'] = str(work / 'stage')
    env['PKG_CONFIG_LIBDIR'] = ':'.join(str(work / 'stage' / str(NEUTRAL_PREFIX / 'deps' / name / 'lib/pkgconfig').lstrip('/')) for name in SOURCES)
    return env


def extract(archive, destination):
    if destination.exists():
        shutil.rmtree(destination)
    destination.mkdir(parents=True)
    with tarfile.open(archive) as tar:
        members = tar.getmembers()
        roots = {member.name.split('/')[0] for member in members if member.name.strip('./')}
        if len(roots) != 1:
            raise RuntimeError('Archive must contain one source directory')
        tar.extractall(destination, filter='data')
    return destination / roots.pop()


def copy_tree(source, destination):
    if destination.is_symlink():
        raise RuntimeError('Refusing to replace a symlinked native dependency')
    if destination.exists():
        shutil.rmtree(destination)
    shutil.copytree(source, destination, symlinks=False)


def validate_native(path, arch='arm64', target=None):
    target = target or default_target(arch)
    max_version = tuple(map(int, target.split('.')))
    while len(max_version) < 3:
        max_version += (0,)
    data = path.read_bytes()
    if b'/Users/' in data or b'Dropbox' in data:
        raise RuntimeError(f'Personal path embedded in native artifact: {path.name}')
    actual_arch = subprocess.check_output(['/usr/bin/lipo', '-archs', str(path)], text=True).strip()
    if actual_arch != arch:
        raise RuntimeError(f'Unexpected native architecture: {path.name}: {actual_arch} (expected {arch})')
    load = subprocess.check_output(['/usr/bin/otool', '-l', str(path)], text=True)
    minimums = re.findall(r'\bminos\s+(\d+(?:\.\d+){0,2})', load)
    if not minimums or any(tuple(map(int, value.split('.'))) > max_version for value in minimums):
        raise RuntimeError(f'Unexpected minimum macOS version: {path.name}: {sorted(set(minimums))}')
    return {'sha256': digest(path), 'architecture': actual_arch, 'minimum_macos': sorted(set(minimums))}


def build_dependencies(project, work, cache=None, force=False, arch='arm64', target=None):
    target = target or default_target(arch)
    work = anonymous_workspace(work)
    env = environment(work, arch=arch, target=target)
    cache = (cache or project / 'vendor-build/portable').resolve()
    cache.mkdir(parents=True, exist_ok=True)
    dest = runtime_dir(project, arch) / 'deps'
    dest.mkdir(parents=True, exist_ok=True)
    cross_args = [f'--host={arch}-apple-darwin', f'--build={platform.machine()}-apple-darwin'] if arch != platform.machine() else []
    records, prefixes = {}, {}
    for name, (version, url, expected) in SOURCES.items():
        neutral = NEUTRAL_PREFIX / 'deps' / name
        prefix = work / 'stage' / str(neutral).lstrip('/')
        output = dest / name
        record = {'version': version, 'url': url, 'sha256': expected,
                  'deployment_target': target, 'architecture': arch, 'static': True,
                  'prefix': str(neutral), 'build_policy': BUILD_POLICY,
                  'path_policy': 'anonymous workspace, DESTDIR and compiler prefix maps'}
        stamp = output / 'build.json'
        if not force and stamp.exists() and json.loads(stamp.read_text()) == record:
            copy_tree(output, prefix)
        else:
            archive = cache / url.rsplit('/', 1)[1]
            if not archive.exists() or digest(archive) != expected:
                with urllib.request.urlopen(url, timeout=90) as response:
                    data = response.read(80 * 1024 * 1024 + 1)
                if len(data) > 80 * 1024 * 1024 or hashlib.sha256(data).hexdigest() != expected:
                    raise RuntimeError(f'Archive checksum mismatch: {name}')
                archive.write_bytes(data)
            source = extract(archive, work / 'sources' / name)
            if name == 'openssl':
                openssl_target = 'darwin64-arm64-cc' if arch == 'arm64' else 'darwin64-x86_64-cc'
                configure = ['./Configure', openssl_target, 'no-shared', 'no-module',
                             'no-tests', f'--prefix={neutral}', f'--openssldir={neutral}/ssl', '--libdir=lib']
                install = ['make', f'DESTDIR={work / "stage"}', 'install_sw']
            else:
                configure = ['./configure', *cross_args, f'--prefix={neutral}', '--disable-shared', '--enable-static']
                configure += ['--disable-openssl', '--disable-samples', '--disable-libevent-regress'] if name == 'event' else ['--enable-lib-only']
                install = ['make', f'DESTDIR={work / "stage"}', 'install']
            with (cache / f'{name}-{arch}.log').open('w') as log:
                for command in [configure, ['make', '-j4'], install]:
                    subprocess.run(command, cwd=source, env=env, stdout=log, stderr=log, check=True, timeout=900)
            license_file = next(file for file in [source / 'LICENSE.txt', source / 'LICENSE', source / 'COPYING'] if file.exists())
            shutil.copy2(license_file, prefix / 'LICENSE.txt')
            (prefix / 'build.json').write_text(json.dumps(record, indent=2) + '\n')
            copy_tree(prefix, output)
            print('Built', name, version, arch, 'macOS', target, flush=True)
        libraries = {file.name: validate_native(file, arch=arch, target=target) for file in sorted((output / 'lib').glob('*.a'))}
        if not libraries:
            raise RuntimeError(f'No static library produced: {name}')
        records[name] = dict(record, libraries=libraries, license_sha256=digest(output / 'LICENSE.txt'))
        prefixes[name] = prefix
    (dest / 'provenance.json').write_text(json.dumps(records, indent=2) + '\n')
    return prefixes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--project', type=Path, default=PROJECT)
    parser.add_argument('--archive-cache', type=Path)
    parser.add_argument('--work-dir', type=Path)
    parser.add_argument('--arch', choices=['arm64', 'x86_64'], default='arm64')
    parser.add_argument('--target')
    parser.add_argument('--force', action='store_true')
    args = parser.parse_args()
    if args.work_dir:
        build_dependencies(args.project.resolve(), args.work_dir, args.archive_cache, args.force, arch=args.arch, target=args.target)
    else:
        with tempfile.TemporaryDirectory(prefix='korben-dns-native-', dir='/private/tmp') as temporary:
            build_dependencies(args.project.resolve(), Path(temporary), args.archive_cache, args.force, arch=args.arch, target=args.target)


if __name__ == '__main__':
    main()
