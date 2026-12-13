#!/bin/sh
set -eu
# Keep the existing service during an upgrade; first activation updates it from
# the new payload. On removal restore DNS before any executable disappears.
# PKEXEC_UID inherited from a package manager started through pkexec is dropped.
if [ "${1:-}" = remove ] || [ "${1:-}" = 0 ]; then
 if [ -x /opt/korben-dns/bin/dns-personnel ]; then
  /usr/bin/env -u PKEXEC_UID /opt/korben-dns/bin/dns-personnel remove-package
  if [ -f /opt/korben-dns/manifest.json ] && [ ! -L /opt/korben-dns ]; then
   /usr/bin/python3 -I - <<'PY'
from pathlib import Path
import json

engine = Path('/opt/korben-dns')
manifest = engine / 'manifest.json'
directories = {engine}
for name in json.loads(manifest.read_text())['files']:
    path = engine / name
    if not path.is_relative_to(engine) or '..' in path.parts or path.parent.resolve() != path.parent:
        continue
    path.unlink(missing_ok=True)
    directories.update(parent for parent in path.parents if parent.is_relative_to(engine))
manifest.unlink()
for directory in sorted(directories, key=lambda item: len(item.parts), reverse=True):
    if directory.is_dir() and not any(directory.iterdir()):
        directory.rmdir()
PY
  fi
 elif [ -e /var/lib/korben-dns/installation.json ] || [ -e /var/lib/korben-dns/network.json ] || [ -e /etc/korben-dns-installation.json ]; then
  echo 'Missing KORBEN DNS engine; repair the installation before removal.' >&2
  exit 1
 fi
fi
