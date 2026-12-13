#!/bin/bash
set -euo pipefail
[[ ${1:-} == --disposable-vm && $(sysctl -n kern.hv_vmm_present) == 1 && $EUID != 0 ]] || exit 2
app='/Applications/KORBEN DNS.app'
bundle=info.korben.dnspersonnel.prototype
base='/Library/Application Support/DNSPersonnel'
ctl="$app/Contents/Resources/dns-personnel"
state="$HOME/Library/Application Support/DNSPersonnel"
sudo -n true
sudo test ! -e "$base"
codesign --verify --deep --strict -R='anchor apple generic and identifier "info.korben.dnspersonnel.prototype" and certificate leaf[subject.OU] = "7V4Q9TGYG6"' "$app"
before=$(networksetup -getdnsservers Ethernet)
previous=$(defaults read "$bundle" dnsOnOpen 2>/dev/null || true)
running() { pgrep -x DNSPersonnel >/dev/null; }
quit_app() { ! running || osascript -e "tell application id \"$bundle\" to quit"; }
stopped() {
    ! running && ! pgrep -x dns-personnel >/dev/null && ! pgrep -x unbound >/dev/null &&
        [[ $(networksetup -getdnsservers Ethernet) == "$before" ]]
}
active() {
    running && pgrep -u _korbendns -x unbound >/dev/null &&
        networksetup -getdnsservers Ethernet | grep -qx 127.0.0.1 &&
        [[ $(dig +short +tries=1 +time=1 @127.0.0.1 health.dns-personnel.test A) == 127.0.0.53 ]]
}
paused() {
    running && pgrep -x dns-personnel >/dev/null && ! pgrep -x unbound >/dev/null &&
        [[ $(networksetup -getdnsservers Ethernet) == "$before" ]]
}
wait_for() {
    local deadline=$((SECONDS + 60))
    until "$@"; do
        if (( SECONDS >= deadline )); then echo "Timeout: $*" >&2; return 1; fi
        sleep .5
    done
    echo "PASS $*"
}
cleanup() {
    if running; then quit_app || true; fi
    case "$previous" in
        1) defaults write "$bundle" dnsOnOpen -bool true ;;
        0) defaults write "$bundle" dnsOnOpen -bool false ;;
        *) defaults delete "$bundle" dnsOnOpen 2>/dev/null || true ;;
    esac
}
stopped
trap cleanup EXIT
mkdir -p "$state"
sudo "$ctl" install-service-root --source-app "$app" --owner "$(id -u)" --source-state "$state"
wait_for stopped
defaults write "$bundle" dnsOnOpen -bool false
open "$app"
wait_for paused
wait_for quit_app
wait_for stopped
defaults write "$bundle" dnsOnOpen -bool true
open "$app"
wait_for active
sudo "$base/Engine.app/Contents/Resources/.runtime/unbound/sbin/unbound-control" -c "$base/state/unbound.conf" fast_reload
wait_for active
wait_for quit_app
wait_for stopped
open "$app"
wait_for active
kill -KILL "$(pgrep -x DNSPersonnel)"
wait_for stopped
sleep 3
stopped
sudo "$ctl" uninstall-service-root
sudo test ! -e "$base"
stopped
echo 'PASS uninstall and DNS restoration'
