#!/usr/bin/env python3
"""Package explicit installers and instructions; never include runtime state."""
import hashlib
import json
from pathlib import Path
import zipfile
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT.parent))
from korben_dns_version import check_versions
VERSION = check_versions()['version']
COMMON = '''
Code propre / Original project code: PolyForm Noncommercial 1.0.0.
Usage non commercial / Noncommercial use. See LICENSE, NOTICE and LICENSING.md.
Third-party licenses and earlier Apache grants remain valid.

FR — Première utilisation
Ouvre KORBEN DNS, puis clique sur le gros bouton pour activer le DNS.
Accepte la demande d’administration de ton système. L’indicateur orange signifie
que le démarrage est en cours ; le bleu confirme que le service est prêt.
« Tester la connexion » vérifie que le DNS du système utilise bien l’application.
Désactiver le DNS ou quitter l’application arrête le moteur et rétablit
automatiquement les DNS précédents du réseau. Une restauration manuelle de
secours reste disponible dans Aide et à propos en cas d’incident. Fermer une
fenêtre laisse l’app dans la zone de notification. Général propose Ouvrir à la
connexion et, séparément, Activer le DNS à l’ouverture (active ou en pause, à
la prochaine ouverture).

FR — Port 53 bloqué, VPN, pare-feu ou FAI
La récursion directe a besoin du port DNS 53 (localement et en sortie UDP/TCP).
KORBEN DNS refuse de démarrer sans modifier tes DNS si un autre programme
utilise déjà le port 53, si un VPN ou un pare-feu bloque le port 53 (par exemple
une protection anti-fuite DNS / Kill Switch sous Windows, identifiée directement
dans l’application ; KORBEN DNS ne contourne jamais le pare-feu d’un VPN), ou si
ton fournisseur d’accès Internet / réseau bloque le port 53 sortant. Sur les VPN
compatibles, tu peux essayer de renseigner 127.0.0.1 comme DNS personnalisé.

Le partage sur le réseau local est facultatif et fermé par défaut. Les domaines
privés et l’activité temporaire sont accessibles par la roue des réglages.
Réglages → Filtres : ajoute AdGuard DNS ou l’URL HTTPS directe d’une liste DNS.
Mes blocages accepte un nom exact, *.exemple.org (sous-domaines seuls) ou
||exemple.org^ (les deux), sans liste. Regex et autres jokers non pris en charge.
Pour un faux positif, vérifie le domaine puis choisis Débloquer, ou ajoute-le
dans Toujours autoriser. Les sous-domaines sont inclus dans l’exception.
Le DNS système utilise 127.0.0.1 et ::1, sans certificat à installer.
Si le navigateur impose un fournisseur DNS, choisis le DNS du système.

EN — First use
Open KORBEN DNS and press the large button to enable DNS. Approve the system
administrator prompt. Orange means starting; blue confirms the service is ready.
“Test connection” checks the system DNS path. Disabling DNS or quitting stops
the engine and automatically restores your previous network DNS settings. A
manual recovery button remains available under Help & About if needed. Closing
a window keeps the app in the tray. General offers Open at login and,
separately, Enable DNS when the app opens (active or paused, at the next launch).

EN — Blocked port 53, VPN, firewall or ISP
Direct recursion requires DNS port 53 (locally and outbound UDP/TCP). KORBEN
DNS refuses to start without changing your DNS if another program already uses
port 53, if a VPN or firewall locks port 53 (for example a Windows VPN DNS leak
protection or kill switch, which the app detects and names locally; KORBEN DNS
never bypasses a VPN firewall), or if your ISP or network blocks outbound port
53. On compatible VPNs, you can try setting 127.0.0.1 as a custom DNS server.

LAN sharing is optional and off by default. Settings contain private domains and
temporary activity. Settings → Filters lets you add AdGuard DNS or a direct
HTTPS DNS-list URL. My blocks accepts an exact name, *.example.org (subdomains
only) or ||example.org^ (both), without a list. Regex and other wildcards are
not supported. Check a domain and select Unblock, or add it under Always
allow; exceptions include subdomains. System DNS uses 127.0.0.1 and ::1,
without a certificate. If a browser overrides DNS, select system DNS.

Version de test non signée / Unsigned test release.
Voir VALIDATION.md pour les plateformes testées et les limites connues.
See VALIDATION.md for tested environments and remaining qualification limits.

SHA256SUMS.txt contient les empreintes des installateurs de cette archive.
Elles détectent une archive corrompue, mais ne prouvent pas sa provenance :
une archive modifiée peut contenir des empreintes recalculées. Compare-les
à celles publiées sur le site officiel : https://dns.korben.info/versions/
Les noms de fichiers diffèrent : compare la valeur. Si elle diffère ou n’y
figure pas, n’installe pas.

SHA256SUMS.txt lists the checksums of the installers in this archive. They
detect a corrupted archive but do not prove its origin: a modified archive
can carry recomputed checksums. Compare them with the official checksums at
https://dns.korben.info/en/releases/
File names differ: compare the value. If it differs or is not listed,
do not install.
'''
TARGETS = [
    ('Windows-x64', 'windows', [f'KORBEN DNS_{VERSION}_x64-setup.exe'],
     'Windows : ouvre le fichier x64-setup.exe. WebView2 est installé au besoin.\n'
     'Windows: open x64-setup.exe. WebView2 is installed if needed.\n'),
    ('Linux-x86_64', 'linux-x86_64', [f'KORBEN DNS_{VERSION}_amd64.deb', f'KORBEN DNS-{VERSION}-1.x86_64.rpm'],
     'Linux PC Intel/AMD 64 bits : ouvre le DEB avec le gestionnaire de logiciels\n'
     'Debian/Ubuntu, ou le RPM avec celui de ta distribution compatible RPM.\n'
     'Linux Intel/AMD 64-bit: install the DEB using Debian/Ubuntu Software, or the\n'
     'RPM using your compatible distribution package manager.\n'
     'Session graphique, systemd et Polkit requis / desktop, systemd and Polkit required.\n'),
    ('Linux-ARM64', 'linux-arm64', [f'KORBEN DNS_{VERSION}_arm64.deb', f'KORBEN DNS-{VERSION}-1.aarch64.rpm'],
     'Linux ARM64 : ouvre le DEB avec le gestionnaire de logiciels Debian/Ubuntu,\n'
     'ou le RPM avec celui de ta distribution compatible RPM.\n'
     'Linux ARM64: install the DEB using Debian/Ubuntu Software, or the RPM using\n'
     'your compatible distribution package manager.\n'
     'Session graphique, systemd et Polkit requis / desktop, systemd and Polkit required.\n'),
]

def main():
    output = ROOT / 'dist' / 'release'
    output.mkdir(parents=True, exist_ok=True)
    releases = []
    for target, source, names, installation in TARGETS:
        files = [ROOT / 'dist' / source / name for name in names]
        for file in files:
            if not file.is_file() or file.is_symlink():
                raise RuntimeError('Missing regular installer: ' + str(file))
        sums = ''.join(hashlib.sha256(f.read_bytes()).hexdigest() + '  ' + f.name + '\n' for f in files)
        path = output / f'KORBEN-DNS-{VERSION}-{target}.zip'
        prefix = f'KORBEN DNS {VERSION} - {target}/'
        with zipfile.ZipFile(path, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
            for file in files:
                archive.write(file, prefix + file.name)
            archive.writestr(prefix + 'INSTALL.txt', f'KORBEN DNS {VERSION}\n\n' + installation + COMMON)
            archive.writestr(prefix + 'SHA256SUMS.txt', sums)
            archive.write(ROOT / 'VALIDATION.md', prefix + 'VALIDATION.md')
            archive.write(ROOT / 'FILTERING.md', prefix + 'FILTERING.md')
            for name in ['LICENSE', 'NOTICE', 'LICENSING.md']:
                archive.write(ROOT / name, prefix + name)
        with zipfile.ZipFile(path) as archive:
            if archive.testzip() is not None:
                raise RuntimeError('ZIP integrity check failed: ' + str(path))
            assert len(archive.namelist()) == len(files) + 7
        releases.append({'file': path.name, 'bytes': path.stat().st_size, 'sha256': hashlib.sha256(path.read_bytes()).hexdigest()})
    (output / 'release.json').write_text(json.dumps({'version': VERSION, 'releases': releases}, indent=2) + '\n')
    print(json.dumps(releases, indent=2))

if __name__ == '__main__':
    main()
