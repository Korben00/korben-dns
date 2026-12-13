"""Apply reviewed local changes only to the verified upstream Unbound source.

Patch identities are build inputs. Packaging refuses a cached runtime whose
record does not match them, even when the upstream version is unchanged.
"""
import hashlib
import json
from pathlib import Path
import re
import subprocess

PATCHES = Path(__file__).resolve().parent / 'shared/unbound-patches'
BINARIES = ('unbound', 'unbound-checkconf', 'unbound-control')


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def records(package='unbound', folder=PATCHES):
    if package != 'unbound':
        return []
    entries = json.loads((folder / 'manifest.json').read_text())
    if not entries:
        raise RuntimeError('Reviewed Unbound patches are required')
    for entry in entries:
        if entry.get('version') != '1.26.2':
            raise RuntimeError('Unexpected Unbound patch source version')
        name, target = Path(entry['filename']), Path(entry['target'])
        if name.name != str(name) or target.is_absolute() or '..' in target.parts:
            raise RuntimeError('Invalid local Unbound patch path')
        for key in ('patch_sha256', 'before_sha256', 'after_sha256'):
            if not re.fullmatch('[0-9a-f]{64}', entry[key]):
                raise RuntimeError('Invalid Unbound patch identity')
        if digest(folder / name) != entry['patch_sha256']:
            raise RuntimeError('Unbound patch checksum mismatch')
    return entries


def apply(package, source, folder=PATCHES):
    entries = records(package, folder)
    for entry in entries:
        target = source / entry['target']
        if (not target.resolve().is_relative_to(source.resolve()) or
                target.is_symlink() or digest(target) != entry['before_sha256']):
            raise RuntimeError('Unbound patch source does not match reviewed preimage')
        subprocess.run(['patch', '--batch', '--forward', '-p1', '-F0', '-i',
                        str((folder / entry['filename']).resolve())], cwd=source,
                       check=True, capture_output=True, timeout=30)
        if digest(target) != entry['after_sha256']:
            raise RuntimeError('Unbound patch result does not match reviewed postimage')
    return entries


def binary_records(folder, suffix=''):
    return {name + suffix: {'sha256': digest(folder / (name + suffix))}
            for name in BINARIES}


def verify_runtime(record, folder, suffix=''):
    if record.get('patches') != records():
        raise RuntimeError('Unbound runtime is stale: rebuild its reviewed patches')
    for name, actual in binary_records(folder, suffix).items():
        if record.get('binaries', {}).get(name, {}).get('sha256') != actual['sha256']:
            raise RuntimeError('Unbound runtime binary does not match its build record')
