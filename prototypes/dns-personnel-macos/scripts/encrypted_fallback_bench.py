#!/usr/bin/env python3
"""Manual check of the encrypted fallback presets on the real network.

Starts a private Unbound on 127.0.0.1:15354 (never port 53, never the system
DNS), forwards to each preset over DNS over TLS and requires local DNSSEC
validation: signed names must carry the AD flag set by this Unbound, and a
deliberately broken signature must fail. Every cache cleanup must succeed
before each preset, and its cache misses must grow by at least the number
of questions, otherwise cache use cannot be ruled out. Then a working preset's
addresses are given a TLS name they do not hold: a signed name must fail
(SERVFAIL or no answer), which proves Unbound checks the certificate's name.
Exit status 1 if any check fails.
"""
import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[1]
SBIN = PROJECT / ".runtime/unbound/sbin"
SIGNED = ["korben.info", "nlnetlabs.nl", "ripe.net"]
BROKEN = "dnssec-failed.org"
# No preset's certificate holds this name.
WRONG_TLS_NAME = "wrong.example.org"
# flush_requestlist, flush_negative and flush_infra leave positive answers in
# place: only flush_zone empties the cache the previous preset warmed.
FLUSHES = (["flush_zone", "."], ["flush_requestlist"], ["flush_negative"], ["flush_infra", "all"])


def dig(name):
    out = subprocess.run(["/usr/bin/dig", "+time=12", "+tries=1", "+dnssec", "-p", "15354", "@127.0.0.1", name, "A"],
                         capture_output=True, text=True).stdout
    status = next((l.split("status: ")[1].split(",")[0] for l in out.splitlines() if "status: " in l), "TIMEOUT")
    flags = next((l.split("flags:")[1].split(";")[0].split() for l in out.splitlines() if l.startswith(";; flags:")), [])
    return status, "ad" in flags


def control(conf, *args):
    run = subprocess.run([SBIN / "unbound-control", "-c", conf, *args], capture_output=True, text=True)
    reply = run.stdout + run.stderr
    if run.returncode:
        return f"error exit {run.returncode}: {reply}"
    return reply


def flush_cache(conf, label):
    """Every cleanup must succeed before another resolver can be measured."""
    for command in FLUSHES:
        reply = control(conf, *command)
        if not reply.startswith("ok"):
            print(f"ÉCHEC {label} {' '.join(command)} refusé: {reply.strip()}", flush=True)
            return False
    return True


def cache_misses(conf):
    for line in control(conf, "stats_noreset").splitlines():
        if line.startswith("total.num.cachemiss="):
            return int(line.split("=", 1)[1])
    return None


def check_presets(presets, conf):
    """Returns whether a preset failed, and the presets that work."""
    failed = False
    working = []
    for preset in presets:
        label, tls_name = preset["label"], preset["tls_name"]
        addresses = [f"{ip}@{preset['port']}#{tls_name}" for ip in preset["addresses"]]
        control(conf, "forward_remove", ".")
        reply = control(conf, "forward_add", "+t", ".", *addresses)
        if not reply.startswith("ok"):
            failed = True
            print(f"ÉCHEC {label} {tls_name} forward_add refusé: {reply.strip()}", flush=True)
            continue
        if not flush_cache(conf, label):
            failed = True
            continue
        before = cache_misses(conf)
        results = {name: dig(name) for name in SIGNED + [BROKEN]}
        after = cache_misses(conf)
        # All four client questions must miss: one failure alone cannot prove
        # the positive replies did not come from the previous resolver's cache.
        contacted = before is not None and after is not None and after - before >= len(results)
        signed_ok = all(results[n] == ("NOERROR", True) for n in SIGNED) and results[BROKEN][0] == "SERVFAIL"
        ok = signed_ok and contacted
        failed |= not ok
        if ok:
            working.append(preset)
        print(("OK   " if ok else "ÉCHEC"), label, tls_name, results, f"cachemiss {before} -> {after}", flush=True)
        if signed_ok and not contacted:
            print("      Pas assez de nouveaux manques en cache pour prouver que ce résolveur a été interrogé pour tous les noms.", flush=True)
    return failed, working


def check_wrong_name(working, conf):
    """Returns whether the forward to a working preset under a wrong TLS name
    was accepted: Unbound would then accept any certificate, and an
    intercepting network could pose as the resolver."""
    if not working:
        print(f"ÉCHEC nom TLS faux ({WRONG_TLS_NAME}) : non concluant, aucun préréglage ne fonctionne.", flush=True)
        return True
    preset = working[0]
    addresses = [f"{ip}@{preset['port']}#{WRONG_TLS_NAME}" for ip in preset["addresses"]]
    control(conf, "forward_remove", ".")
    reply = control(conf, "forward_add", "+t", ".", *addresses)
    if not reply.startswith("ok"):
        print(f"ÉCHEC nom TLS faux {preset['label']} {WRONG_TLS_NAME} forward_add refusé: {reply.strip()}", flush=True)
        return True
    if not flush_cache(conf, f"nom TLS faux {preset['label']}"):
        return True
    # A signed name the cache no longer holds: only the resolver could answer it.
    name = SIGNED[0]
    before = cache_misses(conf)
    status, _ = dig(name)
    after = cache_misses(conf)
    contacted = before is not None and after is not None and after > before
    refused = status in ("SERVFAIL", "TIMEOUT") and contacted
    print(("OK   " if refused else "ÉCHEC"), f"nom TLS faux {preset['label']} {WRONG_TLS_NAME}", {name: status}, f"cachemiss {before} -> {after}", flush=True)
    if not refused:
        print("      Le refus d'un nouveau nom sous le faux certificat n'a pas été confirmé.", flush=True)
    return not refused


def main():
    if not (SBIN / "unbound").exists() or not (SBIN / "unbound-control").exists():
        sys.exit("Unbound introuvable dans .runtime : lancez d'abord scripts/bootstrap.py.")
    presets = json.loads(subprocess.check_output(["cargo", "run", "--quiet", "--locked", "--", "fallback-presets"], cwd=PROJECT))
    with tempfile.TemporaryDirectory(prefix="kd-fallback-") as folder:
        conf = Path(folder) / "unbound.conf"
        log = Path(folder) / "unbound.log"
        conf.write_text(f"""server:
    interface: 127.0.0.1@15354
    do-daemonize: no
    username: ""
    chroot: ""
    directory: "{folder}"
    pidfile: "{folder}/unbound.pid"
    logfile: "{log}"
    module-config: "validator iterator"
    trust-anchor-file: "{PROJECT / 'resources/root.ds'}"
    harden-dnssec-stripped: yes
    val-permissive-mode: no
    tls-cert-bundle: "/etc/ssl/cert.pem"
    discard-timeout: 0
remote-control:
    control-enable: yes
    control-interface: 127.0.0.1
    control-port: 18954
    control-use-cert: no
""")
        engine = subprocess.Popen([SBIN / "unbound", "-c", conf])
        failed = True
        try:
            time.sleep(2)
            if engine.poll() is not None:
                print(f"ÉCHEC Unbound s'est arrêté au démarrage (code {engine.returncode}).", flush=True)
            else:
                failed, working = check_presets(presets, conf)
                failed |= check_wrong_name(working, conf)
        finally:
            engine.terminate()
            try:
                engine.wait(timeout=10)
            except subprocess.TimeoutExpired:
                engine.kill()
                engine.wait()
            if failed and log.exists():
                print("--- 20 dernières lignes de unbound.log ---", flush=True)
                print("\n".join(log.read_text(errors="replace").splitlines()[-20:]), flush=True)
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
