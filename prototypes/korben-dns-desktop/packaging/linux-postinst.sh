#!/bin/sh
set -eu
/usr/bin/chmod 0755 /usr/bin/korben-dns-desktop
# dpkg runs this as root. A package manager started through pkexec passes
# PKEXEC_UID down, which the engine reserves for requests from the interface.
if [ -f /var/lib/korben-dns/installation.json ]; then
 /usr/bin/env -u PKEXEC_UID /usr/lib/KORBEN\ DNS/engine/bin/dns-personnel upgrade-service
fi
