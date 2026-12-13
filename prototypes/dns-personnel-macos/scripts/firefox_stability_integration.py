#!/usr/bin/env python3
"""Real Firefox DoH in disposable profiles, plus controller stability checks.

No existing Firefox profile, OS trust store or system DNS setting is changed.
Private-address TRR replies are enabled only in these isolated test profiles.
"""
import argparse
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import tempfile
import threading
import time
import uuid

from menu_integration import PROJECT, CLI, run, poll

FIREFOX = Path('/Applications/Firefox.app/Contents/MacOS/firefox')
CERTUTIL = Path('/opt/homebrew/opt/nss/bin/certutil')
RESULTS = []


def record(name, detail=True):
    RESULTS.append({'test': name, 'passed': True, 'detail': detail})
    print('PASS', name, flush=True)


def free_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def browser(base, ca, doh_port, http_port, host, trusted, page_url=None):
    profile = base / ('trusted-profile' if trusted else 'untrusted-profile')
    profile.mkdir(mode=0o700)
    subprocess.run([str(CERTUTIL), '-N', '--empty-password', '-d', f'sql:{profile}'], check=True, capture_output=True)
    if trusted:
        subprocess.run([str(CERTUTIL), '-A', '-d', f'sql:{profile}', '-n', 'DNS personnel test CA', '-t', 'C,,', '-a', '-i', str(ca)], check=True, capture_output=True)
    preferences = {
        'network.trr.mode': 3,
        'network.trr.uri': f'https://127.0.0.1:{doh_port}/dns-query',
        'network.trr.allow-rfc1918': True,
        'network.trr.excluded-domains': '',
        'network.proxy.type': 0,
        'security.enterprise_roots.enabled': False,
        'browser.shell.checkDefaultBrowser': False,
        'browser.newtabpage.enabled': False,
        'browser.startup.homepage': 'about:blank',
        'browser.startup.page': 0,
        'browser.startup.homepage_override.mstone': 'ignore',
        'datareporting.policy.dataSubmissionEnabled': False,
        'toolkit.telemetry.enabled': False,
        'app.update.auto': False,
        'network.dns.disablePrefetch': True,
        'network.prefetch-next': False,
        'dom.security.https_only_mode': False,
        'dom.security.https_first': False,
        'browser.cache.disk.enable': False,
    }
    (profile / 'user.js').write_text(''.join(f'user_pref({json.dumps(k)}, {json.dumps(v)});\n' for k, v in preferences.items()))
    url = page_url or f'http://{host}:{http_port}/verified'
    command = [str(FIREFOX), '--headless', '--no-remote', '--profile', str(profile), '--screenshot', str(base / f'{profile.name}.png'), '--window-size', '800,600', url]
    try:
        return subprocess.run(command, capture_output=True, timeout=35 if trusted else 12)
    except subprocess.TimeoutExpired as error:
        if trusted:
            raise
        # An untrusted TRR endpoint can keep Firefox on its retry/error path.
        # The negative assertion also requires its real TLS "unknown ca" alert
        # and the absence of any request to our unique-name web server.
        return subprocess.CompletedProcess(command, 124, error.stdout, error.stderr)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--zone', type=Path, required=True)
    args = parser.parse_args()
    assert FIREFOX.is_file() and CERTUTIL.is_file()
    before = hashlib.sha256(subprocess.check_output(['/usr/sbin/scutil', '--dns'])).hexdigest()
    with tempfile.TemporaryDirectory(prefix='dns-browser-', dir='/private/tmp') as folder:
        base = Path(folder)
        state = base / 'state'
        run(['import', '--file', str(args.zone)], state)
        run(['tls-prepare'], state)
        dns_port, doh_port = free_port(), free_port()
        log = (state / 'test-controller.log').open('w')
        def status(): return run(['status'], state)
        requests = []
        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                requests.append(self.headers.get('Host'))
                content = b'<!doctype html><title>DNS personnel DoH verified</title><h1>DoH verified</h1>'
                self.send_response(200)
                self.send_header('Content-Type', 'text/html')
                self.send_header('Content-Length', str(len(content)))
                self.end_headers()
                self.wfile.write(content)
            def log_message(self, *args): pass
        http = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        thread = threading.Thread(target=http.serve_forever, daemon=True)
        thread.start()
        process = subprocess.Popen([str(CLI), 'manage', '--project', str(PROJECT), '--state', str(state), '--port', str(dns_port), '--doh-port', str(doh_port)], stdout=log, stderr=log)
        try:
            poll(lambda: status()['running'])
            original = status()['controller_pid']
            engine = (state / 'unbound.pid').read_text()
            started = time.monotonic()
            preferences = run(['inspect'], state)['preferences']
            preferences['activity_until'] = int(time.time()) + 300
            labels = [uuid.uuid4().hex, uuid.uuid4().hex]
            preferences['zones'] = [{'suffix': 'browsercheck', 'records': [{'host': name, 'ip': '127.0.0.1'} for name in labels]}]
            config = state / 'prefs-test.json'
            config.write_text(json.dumps(preferences))
            run(['configure', '--file', str(config)], state)
            host = f'{labels[0]}.browsercheck'
            response = browser(base, state / 'tls/ca.pem', doh_port, http.server_port, host, True)
            assert response.returncode == 0, response.stderr[-4000:]
            assert f'{host}:{http.server_port}' in requests, (requests, response.stderr[-4000:])
            poll(lambda: any(e['domain'] == host for e in run(['inspect'], state)['activity']))
            record('firefox_strict_doh_resolves_unique_name_and_loads_page_with_validated_tls', {'firefox': subprocess.check_output([str(FIREFOX), '--version'], text=True).strip(), 'ca_location': 'disposable Firefox NSS profile only', 'native_dns_fallback': False})
            host = f'{labels[1]}.browsercheck'
            response = browser(base, state / 'tls/ca.pem', doh_port, http.server_port, host, False)
            assert f'{host}:{http.server_port}' not in requests
            assert 'unknown ca' in (state / 'unbound.log').read_text()
            record('firefox_rejects_unapproved_ca_and_never_loads_test_page')
            # Losing the optional statistics endpoint must not stop working DNS.
            control = state / 'u.sock'
            hidden = state / 'u-stats-unavailable.sock'
            control.rename(hidden)
            try:
                until = time.monotonic() + 12
                while time.monotonic() < until:
                    run(['doh-test', '--port', str(doh_port), '--name', 'dns-personnel.test'], state)
                    assert process.poll() is None and status()['controller_pid'] == original
                    time.sleep(.3)
            finally:
                hidden.rename(control)
            record('statistics_socket_unavailable_for_12_seconds_does_not_restart_dns')
            # A short controller pause is tolerated; longer freezes are covered
            # by doh_integration.py and still trigger the launchd watchdog.
            os.kill(process.pid, signal.SIGSTOP)
            try:
                time.sleep(8)
                run(['doh-test', '--port', str(doh_port), '--name', 'dns-personnel.test'], state)
            finally:
                os.kill(process.pid, signal.SIGCONT)
            poll(lambda: status()['running'])
            assert process.poll() is None and (state / 'unbound.pid').read_text() == engine
            record('eight_second_controller_pause_keeps_dns_alive_without_restart')
            count = 0
            while time.monotonic() - started < 90:
                run(['doh-test', '--port', str(doh_port), '--name', 'dns-personnel.test'], state)
                assert status()['running'] and status()['controller_pid'] == original
                assert (state / 'unbound.pid').read_text() == engine
                count += 1
                time.sleep(.25)
            record('ninety_second_dns_doh_run_keeps_controller_and_engine_pids', {'seconds': time.monotonic() - started, 'additional_doh_probes': count})
        finally:
            if process.poll() is None:
                process.terminate()
                try: process.wait(timeout=10)
                except subprocess.TimeoutExpired: process.kill(); process.wait()
            http.shutdown(); http.server_close(); thread.join(timeout=2)
            log.close()
    assert before == hashlib.sha256(subprocess.check_output(['/usr/sbin/scutil', '--dns'])).hexdigest()
    record('system_dns_unchanged_and_no_user_firefox_profile_modified')
    (PROJECT / 'evidence/firefox-stability-integration.json').write_text(json.dumps({'version': '0.3.5', 'tests': RESULTS, 'limitations': 'Temporary nonprivileged controller and private Firefox NSS profiles. No OS CA import or interactive certificate prompt. Firefox private-address TRR replies enabled only inside the test profile.'}, indent=2) + '\n')


if __name__ == '__main__':
    main()
