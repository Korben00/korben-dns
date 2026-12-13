#!/usr/bin/env python3
"""One product version for macOS, Windows and Linux; fail builds on drift."""
import argparse
import json
from pathlib import Path
import re
import tomllib

ROOT = Path(__file__).resolve().parent
MAC = ROOT / 'dns-personnel-macos'
DESKTOP = ROOT / 'korben-dns-desktop'


def release():
    value = json.loads((ROOT / 'korben-dns-version.json').read_text())
    if not re.fullmatch(r'(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)', value['version']):
        raise ValueError('The product version must be MAJOR.MINOR.PATCH')
    if type(value['macos_build']) is not int or value['macos_build'] < 1:
        raise ValueError('macos_build must be a positive integer')
    return value


def manifests():
    return [MAC / 'Cargo.toml', DESKTOP / 'core/Cargo.toml', DESKTOP / 'src-tauri/Cargo.toml']


def locks():
    return [(MAC / 'Cargo.lock', {'dns-personnel'}),
            (DESKTOP / 'Cargo.lock', {'korben-dns-core', 'korben-dns-desktop'})]


def json_files():
    return [DESKTOP / 'package.json', DESKTOP / 'package-lock.json', DESKTOP / 'src-tauri/tauri.conf.json']


def check_versions():
    value = release()
    expected = value['version']
    found = []
    for path in manifests():
        found.append((str(path.relative_to(ROOT)), tomllib.loads(path.read_text())['package']['version']))
    for path, names in locks():
        packages = tomllib.loads(path.read_text())['package']
        for name in names:
            versions = [p['version'] for p in packages if p['name'] == name]
            if len(versions) != 1:
                raise ValueError(f'Missing or ambiguous product entry: {path}: {name}')
            found.append((f'{path.relative_to(ROOT)}:{name}', versions[0]))
    for path in json_files():
        data = json.loads(path.read_text())
        found.append((str(path.relative_to(ROOT)), data['version']))
        if path.name == 'package-lock.json':
            found.append(('package-lock.json:packages[root]', data['packages']['']['version']))
    different = [f'{name}: {actual} (expected {expected})' for name, actual in found if actual != expected]
    if different:
        raise ValueError('Product versions are out of sync:\n' + '\n'.join(different))
    return value


def sync_versions():
    version = release()['version']
    for path in manifests():
        text = path.read_text()
        pattern = r'(\[package\][\s\S]*?^version\s*=\s*)"[^"]+"'
        updated, count = re.subn(pattern, lambda m: m[1] + json.dumps(version), text, count=1, flags=re.M)
        if count != 1:
            raise ValueError('Missing package version: ' + str(path))
        if updated != text:
            path.write_text(updated)
    for path, names in locks():
        text = path.read_text()
        updated = text
        for name in names:
            pattern = r'(\[\[package\]\]\nname = "' + re.escape(name) + r'"\nversion = )"[^"]+"'
            updated, count = re.subn(pattern, lambda m: m[1] + json.dumps(version), updated)
            if count != 1:
                raise ValueError('Missing lockfile product version: ' + str(path))
        if updated != text:
            path.write_text(updated)
    for path in json_files():
        text = path.read_text()
        data = json.loads(text)
        changed = data['version'] != version
        data['version'] = version
        if path.name == 'package-lock.json':
            changed |= data['packages']['']['version'] != version
            data['packages']['']['version'] = version
        if changed:
            path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + '\n')
    return check_versions()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--sync', action='store_true', help='Apply the central version to product manifests and lockfiles')
    parser.add_argument('--check', action='store_true', help='Check all product versions without modifying files (default)')
    args = parser.parse_args()
    try:
        result = sync_versions() if args.sync else check_versions()
    except (OSError, ValueError, KeyError) as error:
        parser.exit(1, str(error) + '\n')
    print(f"KORBEN DNS {result['version']}: macOS, Windows and Linux versions match.")
