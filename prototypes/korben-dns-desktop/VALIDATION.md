# KORBEN DNS — validation

## Sortie multi-OS 0.8.36 — macOS build 54 (Apple Silicon & Intel), Windows x64 et Linux x86-64/ARM64

Correctif ciblé sur Linux pour éviter le doublon d’icône dans la zone de notification à la réouverture de session XFCE :

- **Linux (`src-tauri/src/main.rs`)** : sur Linux, la création de l’icône `AppIndicator` est désormais différée tant que `org.kde.StatusNotifierWatcher` n’est pas présent sur le bus de session avec `IsStatusNotifierHostRegistered == true` (avec temporisation de stabilisation de 300 ms et création idempotente sur le thread principal GTK). En lancement manuel dans une session déjà ouverte, l’icône est créée immédiatement ; en l’absence d’hôte StatusNotifier au bout de 10 s (ex. GNOME sans extension AppIndicator), l’icône est créée et la fenêtre s’ouvre.
- **Vérification en direct (Debian 13 + `xfce4-panel 4.20.4`)** : démarrage de `korben-dns-desktop --background` 500 ms avant `xfce4-panel` — avant : doublon `known-items` + `known-legacy-items` avec socket XEmbed dans `wrapper-2.0` ; après : unique entrée StatusNotifier (`known-items`), aucun `known-legacy-items` ni socket XEmbed.
- **Tests** : 55/55 Node UI, compilation Linux arm64 et `cargo check` Windows x64 sans avertissement, `korben_dns_version.py --check`, `release.py` simulation + publication des 7 installateurs 0.8.36.
- **Non exécutés** : macOS Intel (compilé, signé, notarisé sans Rosetta), Windows (code identique à 0.8.34/0.8.35, `cargo check` OK, version synchronisée à 0.8.36).

## Sortie multi-OS 0.8.35 — macOS build 53 (Apple Silicon & Intel), Windows x64 et Linux x86-64/ARM64

Correctif ciblé pour la vérification de mise à jour signée Ed25519 sur macOS :

- **macOS (`DNSPersonnelApp.swift`)** : remplacement de l’appel à `/usr/bin/openssl`
  (LibreSSL 3.3.6 sur macOS, sans support `-rawin` pour Ed25519) par une
  vérification native **Apple CryptoKit** (`Curve25519.Signing.PublicKey`,
  session `URLSession` éphémère sans cookies ni redirections, clé publique
  épinglée).
- **Vérification en direct (`KORBEN DNS.app` 0.8.35 signé/notarisé)** :
  `--update-check` contre `https://dns.korben.info/downloads/latest.json` et
  `latest.json.sig` réussit (`ok: true`, `latest_version: "0.8.34"`,
  `tampered_rejected: true`).
- **Tests** : 55/55 Node UI, `korben_dns_version.py --check`, `release.py`
  simulation + publication des 7 installateurs 0.8.35.
- **Non exécutés** : macOS Intel (compilé, signé, notarisé sans Rosetta), Linux
  et Windows (code identique à 0.8.34, version synchronisée à 0.8.35).

## Sortie multi-OS 0.8.34 — macOS build 52 (Apple Silicon & Intel), Windows x64 et Linux x86-64/ARM64

Mise à jour de sécurité du moteur vers **Unbound 1.26.3** (NLnet Labs,
9 décembre 2026, 11 avis de sécurité corrigés jusqu’à 1.26.2, archive vérifiée
par signature PGP détachée avant épinglage), **10 nouvelles fonctionnalités**
écrites de zéro sur macOS, Windows et Linux, et **3 correctifs issus de retours
terrain** :

- **Correctifs maison Unbound** : trois s’appliquent sans retouche. Dans le
  transport du relais, un bloc sur 24 a été replacé à la main (l’amont ayant
  ajouté au même endroit le correctif de la CVE-2026-134909). Sur les quatre
  fichiers touchés, l’écart entre 1.26.2 corrigée et 1.26.3 corrigée est
  identique à l’écart amont.
- **10 nouveautés (macOS + Windows + Linux)** : pause temporaire des filtres
  sans vidage de cache (`rpz_disable`/`rpz_enable` 5/15/60 min), vérification de
  mise à jour signée Ed25519 opt-in (`latest.json` + `.sig`, désactivée par
  défaut), vidage de cache par domaine (`flush_zone`), support `*.domaine` et
  option sous-domaines par liste, exceptions anti-rebinding (`private-domain:`),
  redirection conditionnelle par domaine liée au réseau (`forward-zone:` avec
  `forward-first: no` + validation stricte `list_forwards` incluant `+i`),
  attribution CNAME/liste via `rpz-log` conservé strictement en mémoire (jamais
  écrit dans `unbound.log`), ordre chronologique corrigé (plus récent en haut)
  et filtres *Tout / Bloqués / Échecs* dans *Activité*, icône de barre des
  tâches adaptative Option A (5 états + menu dynamique Windows/Linux),
  `cache-max-negative-ttl: 300`, et exceptions DNSSEC manuelles temporaires en
  mémoire (`insecure_add`/`insecure_remove`, 15 min / 1 h).
- **Correctifs terrain intégrés** :
  - **Délais `unbound-control`** relevés (`fast_reload` : 25 s sur Linux,
    Windows et macOS ; `status`/`list_forwards`/`list_auth_zones` : 8 s ;
    garde watchdog : 45 s Linux/Windows et 40 s macOS ; `Engine::ready` : 90 s)
    et rechargement de fond `filters.tick` non fatal pour éviter les plantages
    en boucle sur de grosses listes RPZ comme AdGuard DNS.
  - **Purge automatique de `last-error.json`** dès le retour à un état sain
    (`healthy`) et masquage de `previous_error` dans *Aide* tant que le service
    est sain.
  - **NetBird & WireGuard hors NetworkManager** : détection dans `network.py`
    (marqueur `/etc/resolv.conf`, `wt0`, sous-réseaux WireGuard) et détection
    asynchrone `system_reaches_app` dans `Inspector` pour supprimer le faux
    bandeau « autre serveur DNS » lorsqu’un VPN relaie déjà vers KORBEN DNS (et
    guider la cohabitation NetBird sinon).
- **Tests automatisés** : 40 tests des correctifs et signatures Unbound, 246
  tests Rust macOS (1 ignoré), 55 tests Node UI, 35 `network_test.py`, tests
  `korben-dns-site` (`build.py`, `check_site.py` avec vérification Ed25519 de
  `latest.json.sig`, `test_release.py`).
- **macOS ARM64** (`.app` signé Developer ID, notarisé Apple et agrafé) :
  `localization_integration.py`, `settings_integration.py`,
  `appearance_integration.py`, `filtering_integration.py` (15/15 en direct sur
  Unbound 1.26.3), et test E2E en direct des 10 nouveautés (`pause-filters`,
  `add-dnssec-exception`/`remove-dnssec-exception` sur `dnssec-failed.org`,
  `flush-domain`, `private-domain`, `forward-zone`, `cache-max-negative-ttl`,
  non-fuite `rpz: applied` dans `unbound.log`, `check-updates` fail-closed).
- **Debian 13 ARM64** (Lima VZ) : installation `.deb`, `desktop-file-validate`,
  `ldd`, purge automatique d’un `last-error.json` périmé au passage `healthy`,
  frontière IPC `peer.rs`, récursion directe + DNSSEC, blocage A/AAAA/TXT/HTTPS,
  pause/reprise RPZ, exception DNSSEC temporaire sur `dnssec-failed.org`,
  `flush_zone`, transfert conditionnel `corp.lan. IN forward +i 192.0.2.53` seul
  et combiné avec DoT DNS4EU sous blocage port 53 (`nftables` DNAT), secours
  automatique au démarrage, retour direct, restauration DNS et désinstallation
  propres.
- **Windows 11 24H2 ARM64** (QEMU HVF snapshot, installateur x64 en émulation) :
  installation silencieuse NSIS, Unbound 1.26.3, `cache-max-negative-ttl: 300`,
  récursion directe + DNSSEC, frontière `peer.rs`, transfert conditionnel
  `corp.lan. IN forward +i 192.0.2.53`, blocage A/AAAA/HTTPS/TXT, non-fuite
  `rpz: applied` dans `unbound.log`, pause/reprise RPZ, exception DNSSEC
  temporaire sur `dnssec-failed.org`, `flush_zone`, `check-updates` fail-closed,
  DoT DNS4EU combiné avec la zone conditionnelle, désinstallation propre et
  restauration des DNS.
- **Non exécutés** : macOS Intel (compilé, signé, notarisé et vérifié sans
  exécution Rosetta), Linux x86-64 et paquets RPM (vérifiés structurellement,
  mêmes dépendances portables), Windows x64 natif et relais sous Windows.

## Sortie multi-OS 0.8.33 — macOS build 51 (Apple Silicon & Intel), Windows x64 et Linux x86-64/ARM64

Cette version aligne Windows et Linux à parité complète avec macOS sur le
secours chiffré DNS over TLS (DoT), la cession temporaire du DNS réseau, le
diagnostic de domaine personnalisé et la carte de connexion système :

- **Secours chiffré DNS over TLS (Windows & Linux)** : préréglages Quad9,
  DNS4EU, Cloudflare et Google ainsi que serveur DoT personnalisé, mode
  automatique en cas de blocage du port 53 ou mode immédiat (« Utiliser ce DNS
  dès maintenant »), retour périodique en récursion directe et validation TLS
  stricte (`SSL_VERIFY_PEER` avec nom d’hôte SNI).
  - **Linux** : détection automatique du magasin de certificats système
    (`tls-cert-bundle`, fail-closed).
  - **Windows** : `tls-system-cert: yes` combiné au faisceau CA audité embarqué
    (`engine/resources/ca-bundle.pem`, issu de `ca-certificates`) pour pallier
    l’absence de racines tierces dans les installations Windows 11 fraîches
    avant chargement CTL paresseux de Schannel, tout en conservant le refus
    strict sur nom d’hôte invalide.
- **Parité fonctionnelle Windows & Linux** :
  - **Cession temporaire du DNS réseau (`network_dns_yielded`)** : lorsqu’un
    réseau ou un portail captif bloque le port 53 sans secours DoT fonctionnel,
    l’application rend temporairement les DNS au réseau puis reprend la main
    automatiquement dès que le port 53 direct revient.
  - **Test de domaine personnalisé** dans l’onglet *Activité* avec résultat JSON
    détaillé.
  - **Carte de connexion dans *Général*** : adresses locales `127.0.0.1` et
    `::1` avec boutons de copie et bouton « Utiliser KORBEN DNS pour cet
    ordinateur » (`RepairSystemDns`).
- **Validation en conditions réelles (VM + tests automatisés)** :
  - Tests unitaires : 50/50 tests Node, 33/33 `network_test.py`, 168/168 tests
    Rust `korben-dns-core`, 7/7 tests Rust `config` macOS.
  - **macOS Apple Silicon (`arm64`) & Intel (`x86_64`)** : build 51, signés
    Developer ID, notarisés Apple et agrafés.
  - **Debian 13 (Lima VZ)** : installation `.deb`, `.desktop`
    `Categories=Network;`, mode direct (`recursive_local_root`), bascule DoT
    forcée (DNS4EU) et secours automatique au démarrage sous blocage port 53
    simulé par `nftables` DNAT, validation DNSSEC locale (`SERVFAIL` sur
    `sigfail.verteiltesysteme.net`), retour en mode direct, arrêt/restauration
    DNS et désinstallation propres.
  - **Ubuntu 24.04 (Lima VZ)** : même batterie complète validée de bout en bout.
  - **Arch Linux (Lima QEMU HVF, glibc 2.43 / Python 3.14)** : même batterie
    complète validée de bout en bout.
  - **Windows 11 24H2 (`10.0.26100`, QEMU HVF)** : installation silencieuse
    NSIS, présence de `engine/resources/ca-bundle.pem`, `unbound-checkconf.exe`,
    authentification TLS réelle vers DNS4EU + validation DNSSEC, rejet
    fail-closed sur mauvais nom d’hôte TLS, service Windows `KorbenDNS` +
    interface `korben-dns-desktop.exe` sains en mode direct puis bascule en mode
    DoT (`list_forwards` exact, résolution froide + `system-test`), retour en
    mode direct, désinstallation propre et restauration DNS vérifiée.

## Sortie multi-OS 0.8.32 — macOS build 50 (Apple Silicon & Intel), Windows x64 et Linux x86-64/ARM64

Cette version aligne les numéros de version sur tous les systèmes, ajoute le
paquet macOS Intel (`x86_64`, macOS 14+) et intègre les correctifs validés en
VM sur l’ensemble des grandes distributions Linux :

- **macOS Intel (`x86_64`, macOS 14.0+)** : compilation croisée statique sur Mac
  Apple Silicon (`portable_deps.py`, `bootstrap.py`, `build.py --arch x86_64`)
  pour OpenSSL, libevent, nghttp2, Unbound, ldns, `dns-personnel`,
  `korben-dns-bridge`, `DNSPersonnel` et `dns-network`. Tous les binaires sont
  vérifiés en `x86_64`, `minos=14.0`, signés Developer ID et notarisés Apple.
- **Matrice Linux multi-distributions** : validé de bout en bout en VM sur
  Debian 13.7, Debian 12 (systemd-resolved, Raspberry Pi OS / NetworkManager et
  `/etc/resolv.conf` statique), Ubuntu 26.04, Ubuntu 24.04 (base Linux Mint 22),
  Ubuntu 22.04 (base Linux Mint 21), Fedora 43 (SELinux Enforcing), openSUSE
  Leap 16.1 (SELinux Enforcing) et Arch Linux (base Omarchy) :
  - **Menu « Internet »** : fichier `.desktop` dédié (`Categories=Network;`,
    `GenericName`, `Comment` et `Keywords` en français et anglais) validé par
    `desktop-file-validate`.
  - **Fedora 43 Btrfs (`/` en `0775 root:root`)** : `ipc/peer.rs` accepte le bit
    écriture groupe uniquement pour `uid == 0 && gid == 0`.
  - **Compatibilité glibc 2.35 (Ubuntu 22.04 / Mint 21 / EL9)** : désactivation
    d’`arc4random*` à la compilation d’Unbound sous Linux (zéro symbole
    `GLIBC >= 2.35`).
  - **Ubuntu 22.04 (`systemd 249` + `systemd-networkd` DHCP)** : bascule sur la
    politique globale `90-korben-dns.conf` (`DNS=127.0.0.1 ::1`, `Domains=~.`)
    et `default-route no` sur le lien lorsque `resolvectl dns` fusionne le DNS
    DHCP, avec restauration complète à l’arrêt.
  - **`/etc/resolv.conf` statique** : `network.py` ignore le lien symbolique
    `/sbin/resolvconf -> /usr/bin/resolvectl` lorsque `systemd-resolved` est
    inactif ; `-/run/resolvconf` ajouté à `korben-dns.service`.
  - **openSUSE Leap 16** : ajout de `/usr/bin/pkexec` aux dépendances RPM.
  - **Magasins CA système DoH** : prise en charge des quatre familles Linux
    (Debian/Ubuntu/Mint/RPi OS, openSUSE `/etc/pki/trust/anchors`, Arch/Omarchy
    `/etc/ca-certificates/trust-source/anchors`, Fedora/RHEL).
- **Mention Korben & onglet Soutenir** : ajout de « Fait avec ❤️ par Korben ·
  Soutenez-moi » (liens vers `korben.info` et `patreon.com/Korben`) sur l’écran
  principal et de l’onglet « Soutenir » dans les réglages (macOS, Windows et
  Linux, FR et EN).

## Sortie multi-OS 0.8.31 — macOS build 49, Windows x64 et Linux x86-64/ARM64

Cette version aligne les numéros de version sur les trois systèmes et corrige
le démarrage de l’interface Windows et Linux :

- **Fenêtre masquée au lancement à la connexion** : un lancement automatique
  (`--background`) reste dans la zone de notification sur Windows comme sur
  Linux. Le réglage « Afficher la fenêtre à la connexion », désactivé par défaut,
  est enregistré dans `window-at-login.json`. Sous Linux, la fenêtre s’ouvre
  quand même si aucun hôte StatusNotifier (`org.kde.StatusNotifierWatcher`) ne
  paraît sur le bus de session dans les dix secondes, cas d’un GNOME sans
  extension. Une entrée de démarrage déjà active est réécrite au lancement pour
  porter `--background` et le chemin courant. Couvert par le test d’interface
  `app_lifecycle.test.mjs` et par `cargo check` Linux ARM64 et Windows x64 ;
  non qualifié en session Windows ou GNOME réelle.
- **Wayland** : sous GNOME/Mutter récents, le rendu DMA-BUF de WebKitGTK est
  désactivé par défaut, la fenêtre n’est plus repositionnée et les zones de
  saisie de la barre de titre sont rafraîchies après affichage.

## Sortie multi-OS 0.8.30 — macOS build 48, Windows x64 et Linux x86-64/ARM64

Cette version aligne les numéros de version sur les trois systèmes et corrige
trois retours terrain Windows et Linux :

- **Coexistence Windows avec ICS (`SharedAccess`) / WSL2 / Docker** : le contrôle
  pré-démarrage du port 53 et la détection d’écoute (`wfp.rs` / `windows.rs`)
  autorisent désormais le bind wildcard `UDP 0.0.0.0:53` du service Windows
  `SharedAccess` (`LocalSystem` dans `svchost.exe`) pendant qu’Unbound reste
  verrouillé sur `127.0.0.1:53` et `[::1]:53` via WFP. Validé de bout en bout en
  VM Windows 11 24H2 avec ICS actif (`192.168.137.1`), zone racine locale
  vérifiée DNSSEC/ZONEMD, restauration DNS et désinstallation propre.
- **Paquets RPM portables (openSUSE Tumbleweed & Fedora)** : `tauri.linux.conf.json`
  utilise les capabilities RPM standard (`libwebkit2gtk-4.1.so.0()(64bit)`,
  `libgtk-3.so.0()(64bit)`, `libayatana-appindicator3.so.1()(64bit)`,
  `/usr/bin/certutil`) au lieu de noms de paquets spécifiques à Fedora. Validé
  par installation réelle `zypper` + `ldd` sous openSUSE Tumbleweed et résolution
  `dnf` sous Fedora 45, ainsi que par retour utilisateur sur openSUSE Tumbleweed.
- **Détection des conflits DNS WireGuard sous Linux** : `helpers/network.py` et
  `ui/home.js` distinguent un relais WireGuard exclusif (`WireGuard`) d’un
  mélange conflictuel `127.0.0.1` + DNS WireGuard dans `/etc/resolv.conf` ou
  `systemd-resolved` (`Conflit DNS avec WireGuard` / `WireGuard conflict`), sans
  faux positif pour le split-DNS par domaine ou les tunnels sans DNS.

## Sortie multi-OS 0.8.29 — macOS build 47, Windows x64 et Linux x86-64/ARM64

Cette version aligne le cycle de vie, la gestion du port DNS 53 et l’interface
bilingue français/anglais sur les trois systèmes :

- **Restauration automatique des DNS à la désactivation et à la fermeture (`Quitter`)**
  sur macOS, Windows et Linux, sans boîte de dialogue de choix supplémentaire.
  L’affichage du **DNS actuel** (`Current DNS`) reflète désormais les adresses
  réellement configurées sur la machine.
- **Refus de démarrage sans modifier les DNS du système si le port 53 est
  indisponible** : occupation locale du port 53, blocage local `10013` / filtre
  tiers ou blocage du port 53 par le FAI / réseau. Sous Windows, le contrôleur
  interroge la table WFP en lecture seule (`FwpmFilterEnum0` /
  `FwpmProviderGetByKey0`) pour nommer localement le filtre ou programme
  responsable (en donnant priorité aux filtres `BLOCK` explicites sur le port 53
  ou DNS avant les filtres sortants génériques) sans jamais contourner le pare-feu
  d’un VPN ni exporter ce nom dans le diagnostic JSON.
- **Compatibilité Linux hybride** : lorsque `NetworkManager` tourne mais laisse
  les interfaces physiques en état `unmanaged` (Ubuntu 24.04 avec `netplan` /
  `systemd-networkd`), `helpers/network.py` bascule automatiquement vers
  `systemd-resolved`.
- **Interface épurée et bilingue FR/EN** : les réglages de relais HTTPS restent
  masqués tant qu’aucun relais officiel n’est disponible.

### Vérifications réalisées pour 0.8.29

- **Tests automatisés** : 238 tests Rust macOS (1 ignoré : pilote réseau de
  laboratoire), 166 tests unitaires Rust `korben-dns-core` + 1 test IPC
  `slow_inspection` (1 ignoré), compilation croisée `x86_64-pc-windows-gnu` sans
  avertissement, 58 tests Swift macOS (`power_integration.py`), 43 tests JS
  d’interface (dont parcours français et anglais), 26 tests Python réseau
  (`network_test.py`), 32 tests de signatures, 25 tests de dossiers privés,
  8 tests de correctifs Unbound, tests Go `relay-bridge` et `check-source.py`
  (0 anomalie).
- **VM Windows 11 réelle** : reproduction d’un filtre noyau WFP dynamique
  bloquant le port 53 (modèle *NordVPN DNS Leak Protection* sur
  `FWPM_LAYER_ALE_AUTH_CONNECT_V4` avec `IP_REMOTE_PORT=53`, provoquant un vrai
  `os error 10013`) ; le service 0.8.28+ refuse le démarrage sans modifier les
  DNS Ethernet (`172.16.214.2`), renvoie `conflict_program="NordVPN DNS Leak
  Protection"` ; après retrait du filtre WFP, le démarrage récursif valide la
  racine locale, résout `korben.info` sur `127.0.0.1` et rétablit `172.16.214.2`
  à l’arrêt. Les 14 tests PowerShell `network_windows_test.ps1` passent.
- **VM Ubuntu 24.04 réelle** : installation du `.deb`, lancement de la véritable
  interface sous `Xvfb`, activation sur `127.0.0.1`/`::1`, `apt update` fonctionnel,
  fermeture avec rétablissement automatique des DNS initiaux et `apt update`
  fonctionnel, puis refus propre avec identification du processus lorsqu’un autre
  programme écoute sur le port 53.
- **Limites conservées** : l’installeur Windows reste non signé ; la distribution
  macOS est signée Developer ID et soumise à la notarisation Apple (voir le
  justificatif `.verification.json`). Ces validations ne remplacent pas un audit
  de sécurité indépendant des changements postérieurs à la 0.5.1.

## Refus réseau et mesures incomplètes 0.8.11 — macOS build 33

Un moteur local et une racine en cache peuvent rester disponibles alors que
les autorités extérieures ne fournissent plus de réponse exploitable. Les
refus DNS explicites sur UDP et TCP sont distingués d’un silence réseau et
d’une erreur interne. Les mesures directes ne sont pas des réponses DNSSEC
validées et ne permettent pas d’identifier l’opérateur, le VPN ou le filtre
responsable. Une erreur de ressource, un worker absent ou un paquet malformé
reste inconclusif.

Une panne extérieure mesurée conserve le moteur, son cache positif et ses
noms privés. Les chemins sont de nouveau contrôlés après quinze secondes,
avec un nouvel échec récursif frais. Le délai de cinq minutes est réservé à
un véritable essai de transport appliqué, validé ou annulé ; il ne retarde
plus une simple mesure incomplète. Une perte isolée de sonde ne déclenche
pas de redémarrage. Deux observations complètes indépendantes, séparées
par de nouveaux échecs, peuvent encore autoriser une réparation bornée du
moteur récursif malgré des chemins fonctionnels. Les contrôles indépendants
d’un moteur local arrêté ou muet restent actifs.

La matrice réelle utilise Unbound, des proxys de paquets isolés et le moniteur
final : onze scénarios et 45 contrôles passent avec des empreintes de sources,
driver et banc stables. Le refus des deux transports et le silence conservent
le processus et le cache ; le retour du même chemin sans intervention est
mesuré à 1,494 et 14,288 secondes. La perte volontaire d’un seul DNSKEY `.org`
est retentée sans attendre cinq minutes ni redémarrer. Les essais de transport
échoués et annulés restent couverts. Aucun réglage DNS du Mac n’est modifié.
Ces simulations ne qualifient pas un partage iPhone physique.

Le contrôleur du paquet macOS signé passe également la panne de récursion
injectée avec réparation bornée et reprise, ainsi que la conservation d’un
RRset A : TTL 3598 à 3539 en 58,109 secondes, compteur de cache 13 à 14.
87 tests Rust natifs et 93 du moteur partagé passent, avec Clippy sans
avertissement. Ces 93 tests passent aussi sur Linux ARM64 natif. Les 27
contrôles Swift et neuf tests JavaScript passent. Les 13 états du panneau et
onze vues de réglages sont rendus en français et en anglais, sans changer les
DNS système. Le message distingue le refus réseau d’une reconnexion locale.

## Adaptation du transport des autorités 0.8.10 — macOS build 32

Une racine locale validée et un moteur à l’écoute ne prouvent pas que les
autorités extérieures répondent. Unbound retente habituellement UDP après un
silence ; le repli TCP d’un client local ne change pas ce transport amont.
Un laboratoire a reproduit une panne avec des paquets UDP perdus ou refusés,
alors que les mêmes autorités répondent en TCP avec DNSSEC.

Après deux contrôles globaux échoués, le contrôleur compare les chemins directs
UDP/TCP vers des autorités fixes sur IPv4/IPv6. Un avantage observé autorise
un essai en place ; deux SOA extérieurs frais et validés par DNSSEC sont requis
avant confirmation. Un échec ou une annulation restaure le choix précédent.
Les deux directions sont couvertes, y compris un changement de comportement
sans changement d’adresse ou de route. Deux délais d’essai indépendants évitent
les bascules répétées sans retarder un premier retour utile.

Le test a aussi découvert un DNSKEY TLD légitimement tronqué en UDP : ce paquet
prouve la joignabilité du transport, sans prouver la validité de la réponse
complète. Il peut justifier un essai UDP, qui doit encore obtenir les deux
SOA DNSSEC. Aucun DNSKEY tronqué n’est accepté comme donnée validée.

`tests/upstream_transport_scenarios.py` vérifie neuf scénarios et 33 contrôles :
réseau normal, silence UDP, refus UDP, panne des deux transports, échec et
annulation d’un essai TCP, retour vers UDP sans nouvel événement réseau, échec
et annulation d’un essai UDP après validation de TCP. Les échanges passent par
de vrais proxys de paquets vers les autorités authentiques, avec le vrai
moniteur Rust et Unbound. Les réponses restent soumises à DNSSEC. Le PID et le
cache positif sont conservés ; clients UDP, IPv6, AAAA, noms privés et
rechargements de configuration sont vérifiés. Les neuf cas passent, avec des
empreintes identiques des sources et du driver sur toutes les sous-preuves.
Les événements de changement de route sont injectés dans le moniteur : ce
laboratoire ne reproduit pas un réseau mobile physique ou une session VPN.

78 tests Rust macOS et 84 du moteur partagé passent, avec Clippy sans
avertissement. Ces 84 tests passent aussi sur Linux ARM64 natif. Les 26 contrôles
Swift et huit tests JavaScript passent. Le paquet macOS signé est vérifié avec
la récursion réelle, un cache dont le TTL décroît sans purge, les filtres et
les réponses A/AAAA UDP retardées sur les deux familles IP. Ces tests ne
modifient pas les DNS du système. Le diagnostic ajoute des mesures réseau
bornées et des compteurs sans historique de navigation ; les observations
directes sont explicitement distinctes d’une validation DNSSEC.

## Réponses UDP abandonnées et contrôles indépendants 0.8.9 — macOS build 31

Unbound 1.26.2 utilise par défaut `discard-timeout: 1900`. Une récursion qui
prend plus de 1,9 seconde peut continuer et remplir le cache, tout en abandonnant
la réponse au client UDP. Ce défaut de configuration est reproduit avec le
paquet publié 0.8.8 : une autorité locale de test répond positivement après
2,5 secondes, le client UDP expire et le compteur d’abandon passe de zéro à un ;
une requête TCP suivante reçoit la réponse mise en cache. Cela ne prouve pas à
lui seul le trajet réseau exact de chaque incident antérieur.

La configuration commune fixe `discard-timeout: 0`. Les limites de requêtes,
de sockets, de mémoire, les ACL et DNSSEC restent actives. Le même essai réussit
avec le paquet final : réponses A et AAAA sur UDP IPv4 et IPv6, retardées de
2,5 à 4 secondes, reçues sans repli TCP du client ni abandon. Les durées mesurées
vont de 2,501 à 4,006 secondes. Le test utilise une autorité locale non signée
limitée à une zone temporaire, sans modifier la validation des domaines publics
ni les DNS du système. `tests/health_scenarios.py --case late_udp` le reproduit.

Les trois anciens noms de contrôle partageaient un opérateur d’autorités. Les
quatre nouveaux noms sont répartis entre des autorités différentes ; un succès
frais indépendant interdit une reconnexion globale. Les filtres et zones privées
sont respectés, avec au moins deux sondes admissibles pour conclure à un échec
global. Seuls les SOA sont invalidés. Une preuve de cache conserve le RRset A du
même nom contrôlé : TTL de 3599 à 3539 en 59,947 secondes, puis compteur de cache
de 14 à 15, sans purge ni redémarrage. Une tâche périmée ou annulée ne fait plus
appliquer un ancien résultat. Une absence de route est distincte d’un moteur
en panne ; elle n’entraîne pas de purges ou de redémarrages répétés hors ligne.

La matrice réelle couvre quinze vérifications : panne des trois anciens noms,
panne isolée d’une nouvelle autorité, blocage de toutes les sondes par une liste,
exception manuelle, sonde unique défaillante, collision privée refusée, panne des
quatre groupes avec récupération et backoff, pause/quitter pendant un contrôle,
conservation du cache et réponses UDP lentes. Elle s’exécute sur ports isolés.

Huit autres scénarios du runtime macOS passent : commande de journal retardée,
arrêt d’Unbound, garde suspendue, moteur suspendu, contrôleur suspendu, véritable
renouvellement signé de racine avec un retard de plus de 30 secondes, restauration
confirmée de l’ancienne génération après trois délais, et expiration du bail
de test suivie de récursion directe DNSSEC. Les délais ne tuent plus une garde
qui constate une progression réelle. Le remplacement après arrêt d’Unbound est
mesuré à 0,534 seconde ; après suspension du moteur, à 18,805 secondes.

58 tests Rust natifs et 64 tests du module partagé passent sur macOS ; les
64 tests partagés passent aussi sur Linux ARM64 natif. Les contrôles Clippy
correspondants passent sans avertissement. Les 25 vérifications Swift et six
tests de formulaires Windows/Linux passent. Les tests de contrôle retardé,
de filtrage du paquet et les sept scénarios de reprise avec 188 requêtes passent.
Ces essais de suspension de processus ne constituent pas un cycle matériel
Sleep/Wake ; les reconstructions Windows x64 et Linux x86-64 ne sont pas une
nouvelle qualification sur du matériel natif. Aucun nouvel audit indépendant
n’est revendiqué. Les preuves techniques détaillées restent hors du dépôt.

## Contrôles lents et cache 0.8.8 — macOS build 30

Un retard de commande `unbound-control list_forwards` au-delà de trois secondes
reproduit l’arrêt du contrôleur 0.8.7 avec « Délai maximal du composant dépassé ».
La même injection ne fait plus quitter la 0.8.8 : le contrôle de mise en route
est retenté dans sa fenêtre bornée. Cela confirme un défaut du code ; le rapport
de l’incident initial ne permet pas de nommer rétrospectivement sa commande.

Le test réel `tests/control_delays.py` retarde aussi les commandes d’invalidation
du cache pendant le fonctionnement. Les réponses DNS continuent, le compteur
de réponses en cache progresse, les PID restent stables et aucune purge ni
reconnexion n’est déclenchée par ces seuls délais. Les filtres, domaines privés
et préférences sont conservés. Le dernier échec de contrôle reste dans le
diagnostic après retour à la normale. Une panne DNS réelle reste distincte
d’un résultat de contrôle indéterminé. Une cinquième vérification provoque les
deux problèmes simultanément : la panne DNS reste détectée et réparée, sans
remplacer le contrôleur. Aucun réglage DNS du système n’est modifié.

48 tests Rust natifs, 53 tests Rust du module commun exécutés sur macOS, les
deux contrôles Clippy sans avertissement et 25 tests d’actions SwiftUI passent.
Les six tests de formulaires Windows/Linux et les cinq parcours de langue de
l’app signée passent. Le test de filtrage avec le moteur final passe également.
Les scénarios réels de récursion refusée, de délais sans réponse, de panne
limitée à un TLD et de réseau revenu tardivement passent. La suite de reprise
du paquet passe sept scénarios et 188 requêtes, dont une suspension collective
des processus pendant 50 secondes. Ce test ne reproduit pas une veille matérielle.

Sur Linux ARM64 natif, les 53 tests Rust et les neuf contrôles de retour tardif
du réseau passent avec le paquet reconstruit. Les commandes restent réactives
(249 ms au maximum dans cet essai). Les paquets Windows x64 et Linux x86-64
sont compilés par compilation croisée ; ils ne constituent pas une nouvelle
validation native de ces cibles. L’app et le DMG macOS sont signés Developer ID,
acceptés par Apple et munis de leurs tickets. Gatekeeper accepte le DMG.

Le diagnostic ne stocke que les noms de contrôle publics fixes, leurs durées,
codes DNS et motifs d’échec ; aucun nom issu de la navigation n’est ajouté.
Les délais restent bornés. Le cache positif, DNSSEC et l’absence de résolveur
tiers de repli sont conservés. Aucun nouvel audit indépendant n’est revendiqué.

## Reprise et récursion 0.8.7 — macOS build 29

Le défaut signalé après veille concernait toute la résolution, pas uniquement
un domaine. Des réponses encore en cache ne permettent pas de conclure à une
récursion saine. La surveillance vérifie désormais trois domaines d’exemple
signés après invalidation de leurs zones, et distingue les échecs partiels.
Le retour de veille recrée le moteur en place. L’interface diffère sa commande
si une opération est en cours et réessaie si le contrôleur est indisponible.
Les réponses négatives et les informations d’autorités injoignables sont
nettoyées de façon bornée lorsque le réseau revient tardivement.

Sur macOS, 47 tests Rust natifs, 52 tests du module commun, les deux contrôles
Clippy sans avertissement et 24 tests des actions SwiftUI passent. Ces derniers
couvrent une opération en cours au réveil, un échec temporaire de commande,
les notifications multiples et la priorité de la pause. Six tests de formulaires
Windows/Linux passent également. Les cinq parcours de langue du paquet macOS
signé passent sans modifier les préférences du système.

Quatre essais réels du contrôleur et d’Unbound sur ports isolés passent :
échec des domaines délégués avec racine et TLD disponibles, requêtes sans
réponse, panne limitée à un TLD et réseau indisponible pendant 40 secondes
après reconnexion. La récursion reprend automatiquement ; les filtres, noms
privés, commandes de pause et fermeture sont conservés. Les contrôles restent
réactifs, avec au plus 619 ms mesurées pendant ces essais macOS. Aucun réglage
DNS ni certificat de confiance du système n’est modifié.

La suite de reprise macOS passe sept scénarios et 191 requêtes, dont trois
rafales de notifications et une suspension collective des processus pendant
50 secondes avec reprise du watchdog en premier. Les trois reconnexions prennent
respectivement 2,505 s, 2,436 s et 2,454 s dans cet environnement. Ce test vérifie
un arrêt d’ordonnancement ; il ne reproduit pas une veille matérielle du MacBook
de test. Le cycle matériel réel reste à confirmer sur l’ordinateur concerné.

Sur Linux ARM64 natif, 52 tests Rust passent. Le scénario de retour tardif du
réseau passe avec le paquet reconstruit : neuf contrôles réussis, récupération
en 42,535 s après injection incluant les 40 s de panne volontaire, commandes
réactives avec 270 ms au maximum. La pause, la fermeture et les préférences
sont préservées. Les paquets Windows x64 et Linux x86-64 sont compilés par
compilation croisée ; ces essais ne constituent pas une validation native
sur ces deux cibles.

L’app et le DMG 0.8.7 sont signés Developer ID, acceptés par Apple et portent
leurs tickets de notarisation. Gatekeeper accepte le DMG. Les numéros de version
des trois OS sont alignés. Le correctif ne relâche pas DNSSEC et n’ajoute aucun
résolveur tiers de repli. Aucun nouvel audit indépendant n’est revendiqué.

## Correctif de récursion 0.8.6 — macOS build 28

Le diagnostic reçu en 0.8.3 montre une racine en cache qui répond, alors que
des noms publics renvoient SERVFAIL ou expirent. Il ne permet pas d’établir
la cause réseau exacte. Le contrôle synthétique local ne détectait pas cet
état ; la nouvelle surveillance vérifie des SOA de TLD hors cache avec DNSSEC,
en tâche séparée et sans nom de navigation.

Les contrôleurs passent 46 tests Rust macOS et 51 tests du module Windows/Linux
exécutés sur macOS. Le paquet macOS signé a été utilisé sur ports isolés pour
reproduire une récursion refusée et vérifier sa récupération. Des essais réels
séparés couvrent les délais sans réponse et une panne persistante. Un autre essai
confirme qu’un échec limité à un TLD ne redémarre pas le moteur. Les filtres,
domaines privés, commandes de pause et fermeture sont conservés. Le contrôle
reste réactif pendant la panne ; les nouvelles tentatives sont espacées.

La suite de reprise passe sept scénarios et 189 requêtes, dont une suspension
collective des processus de 50 secondes. Ce test ne simule pas la veille physique
du matériel. Les essais réels de politiques filtrantes passent également avec
le moteur du paquet. Les aperçus natifs passent en français et en anglais,
avec onze états du menu et onze vues de réglages par langue. Le test IPC réel
vérifie qu’une lecture expirée produit un message compréhensible et que la
requête suivante peut réussir.

L’app et le DMG macOS 0.8.6 sont signés Developer ID, acceptés par le service
de notarisation Apple et portent leurs tickets. Gatekeeper accepte le DMG.
Les sources et numéros de version sont alignés pour les trois OS. Les six
installateurs 0.8.6 ont été recompilés puis publiés sur dns.korben.info : macOS
Apple Silicon, Windows x64 et Linux ARM64/x86-64 en DEB et RPM. Chaque fichier
a été téléchargé depuis le site et comparé à son empreinte SHA-256 locale.

Sur Linux ARM64, les 51 tests Rust du module partagé passent également. Un
essai réel sur ports isolés reproduit une récursion refusée alors que le cache
et les réponses locales fonctionnent encore : le moteur récupère en 65,242 s,
sans perdre les filtres ni les noms privés. Les commandes restent réactives
(192 ms au maximum durant cet essai), la pause est respectée et la fermeture
arrête le moteur de test. Aucun réglage DNS de la machine n’est modifié.

Les paquets Windows x64 et Linux x86-64 sont compilés par compilation croisée.
Ces résultats ne constituent pas une validation native du correctif sur ces
deux cibles ; l’installeur Windows reste non signé.
La version 0.8.6 n’a pas fait l’objet d’un nouvel audit de sécurité indépendant.

## Livraison 0.8.3 — recompilation et séparation des licences

Version commune 0.8.3, macOS build 23. Cette distribution reprend le moteur et
les correctifs fonctionnels validés en 0.8.2. Le code propre est proposé sous
PolyForm Noncommercial 1.0.0 ; les licences tierces et les droits Apache déjà
accordés sur les copies antérieures restent valables. Le texte Apache des
dépendances est conservé séparément du texte de licence du projet.

Les quatre cibles sont recompilées : macOS Apple Silicon, Windows x64,
Linux ARM64 et Linux x86-64. Le DMG est monté et contrôlé, l’app macOS finale
est lancée dans cinq configurations de langue, et les installeurs embarquent
les notices du projet et des dépendances. Les nouveaux rapports de reprise et
d’installation portent le suffixe `083`. Les 3 009 scénarios et 43 182 requêtes
du tableau historique ci-dessous restent des mesures de la 0.8.2, sans être
renommés artificiellement en résultats 0.8.3. Aucun nouvel audit indépendant
n’est revendiqué. La veille matérielle et les installations RPM restent à qualifier.

## Livraison 0.8.2 — reprise après veille et changement de réseau

La détection de veille compare une horloge qui inclut la suspension avec une
horloge qui l’exclut, indépendamment des corrections d’heure :
`mach_continuous_time`/`mach_absolute_time` sous macOS,
`CLOCK_BOOTTIME`/`CLOCK_MONOTONIC` sous Linux et
`GetTickCount64`/`QueryUnbiasedInterruptTime` sous Windows. Le garde-fou accorde
un délai de reprise borné seulement quand il a lui-même été suspendu ; un
contrôleur bloqué alors que le garde-fou tourne reste arrêté. L’expiration de
la racine, l’identité du processus et les contrôles d’heure ne sont pas désactivés.

Le service recrée le moteur avec ses filtres, ses domaines privés et son DoH
après un réveil ou un changement des interfaces IPv4/IPv6, même sans partage LAN.
macOS envoie aussi la notification native `didWake`. Les événements rapprochés
sont regroupés ; une répétition tardive du même réveil est temporisée. Le mode
en pause et la fermeture de l’interface restent prioritaires. La racine locale
encore valide est réutilisée sans attendre un téléchargement HTTPS en cours ;
une racine expirée reste exclue et la récursion directe doit valider DNSSEC.
Les DNS du système restent locaux : aucun résolveur tiers de repli n’est ajouté.

Les essais de suspension de processus et de coupure réseau sont distingués
d’une véritable veille matérielle. La VM macOS 26.6.2 ne produit pas de cycle
Sleep/Wake complet avec Virtualization.framework ; ce n’est pas compté comme
une veille physique réussie. Aucun test ne met le Mac hôte en veille.

### Résultats exécutés sur la version finale

Version commune **0.8.2**, macOS **build 22**, le 27 octobre 2026.

| Banc de reprise du contrôleur produit | Étapes réussies | Échecs |
|---|---:|---:|
| macOS Apple Silicon, DNS et DoH sur ports isolés, suspension collective de 50 s | 7 | 0 |
| macOS 26.6.2 (25G83), service launchd installé, coupures et adresses réseau réelles | 8 | 0 |
| Ubuntu 24.04 ARM64, moteur du DEB, suspension collective de 50 s | 7 | 0 |
| Windows 11 ARM64, moteur x64 installé, demandes de reprise répétées | 6 | 0 |
| Linux x86-64, moteur du DEB exécuté sous QEMU | 6 | 0 |

Le banc de reprise envoie trois séries de huit événements, vérifie un seul
remplacement du moteur par série et conserve le même contrôleur. Il interroge
réellement le DNS privé, le DNS public, les blocages A/AAAA/TXT/HTTPS, UDP/TCP en
IPv4/IPv6 et DoH GET/POST avec TLS et HTTP/2 vérifiés. Les préférences et
l’empreinte du certificat restent identiques. Une reprise en pause ne démarre
aucun moteur. Après la suspension collective, le garde-fou est volontairement
réveillé avant le contrôleur. Les quatre bancs sur ports isolés totalisent
**685 requêtes** ; les essais du service macOS installé sont comptés séparément.

La VM macOS teste aussi le retrait et le retour du réseau, quatre ajouts/retraits
d’adresses IPv4/IPv6 avec le partage LAN désactivé, et le gel du contrôleur seul.
Dans ce dernier cas, le garde-fou l’arrête toujours et launchd le récupère avec
la session de l’application encore présente. Les changements réseau en pause
n’activent pas le DNS et ne restaurent aucun résolveur tiers.

| Matrice de non-régression des filtres | Scénarios | Requêtes DNS | Échecs |
|---|---:|---:|---:|
| macOS, moteur embarqué | 1 003 | 14 394 | 0 |
| Windows, moteur installé | 1 003 | 14 394 | 0 |
| Linux ARM64, moteur du DEB | 1 003 | 14 394 | 0 |
| Total | **3 009** | **43 182** | **0** |

Les essais installés passent aussi leurs 18 étapes Windows et leurs 9 étapes de
filtrage plus 9 étapes de cycle de vie Linux. Les suites unitaires réussissent
41 tests Rust macOS, 47 Linux et 46 Windows, ainsi que 18 scénarios du modèle
Swift et 6 tests JavaScript. Clippy strict passe sur les trois cibles ; les
contrôles du dépôt de développement, la synchronisation des versions
et la localisation de l’app macOS finale passent également.

Le DMG est monté et vérifié : 68 fichiers, contenu et permissions de la copie
installée, signature locale et intégrité de l’archive. Le test de paquet ne
prétend pas vérifier l’interface graphique sur macOS 26 ; le service de cette
app est exécuté séparément dans la VM macOS 26.6.2.

Les rapports JSON portent le suffixe `082` dans les dossiers `evidence/`. Les
rapports, journaux, paquets et sommes SHA-256 sont réunis dans
`output/KORBEN-DNS-0.8.2/`. La couverture ne garantit pas l’absence de panne sur
tous les matériels : la veille physique du MacBook de test, Windows x64 natif et
les distributions RPM restent à qualifier. Cet essai fonctionnel ne remplace pas
l’audit de sécurité indépendant de la version 0.5.1.

Références : [notification de réveil Apple](https://developer.apple.com/documentation/appkit/nsworkspace/didwakenotification),
[horloges Linux](https://man7.org/linux/man-pages/man2/clock_gettime.2.html),
[temps actif Windows](https://learn.microsoft.com/en-us/windows/win32/api/realtimeapiset/nf-realtimeapiset-queryunbiasedinterrupttime).

## Livraison 0.8.1 — matrice réelle des filtres, 27 octobre 2026

Cette livraison corrige les défauts trouvés par les essais, puis rejoue les
scénarios sur les moteurs des trois systèmes. Version commune 0.8.1, macOS
build 21. Les preuves détaillées sont conservées dans `evidence/` et dans le
dossier de livraison `output/KORBEN-DNS-0.8.1/` du dépôt de développement.

| Matrice finale exécutée | Scénarios | Requêtes DNS | Échecs |
|---|---:|---:|---:|
| macOS Apple Silicon, moteur Unbound de l’app | 1 003 | 14 394 | 0 |
| Windows 11 ARM64, moteur x64 sous émulation | 1 003 | 14 394 | 0 |
| Ubuntu 24.04 ARM64, moteur du DEB | 1 003 | 14 394 | 0 |
| Total de la matrice | **3 009** | **43 182** | **0** |

Contrôles supplémentaires réussis : 16 étapes de filtrage avec l’app macOS
finale et la vraie liste AdGuard ; 18 étapes sur l’installation Windows avec
propriétaire non administrateur ; 9 étapes de filtrage et 9 de cycle de vie sur
le DEB Linux installé ; 10 étapes sur le moteur du DEB Linux x86-64 exécuté sous
QEMU. Les tests unitaires comptent 36 succès macOS, 42 Linux, 41 Windows, ainsi
que 16 scénarios du modèle Swift et 6 tests de formulaires JavaScript.
Clippy strict et les contrôles obligatoires du dépôt de développement
réussissent. Les tests de localisation de l’app finale passent également.
Le parcours du contrôleur complet réussit aussi ses **9 étapes sur chacun des
trois OS**, dont les 24 changements appliqués dès leur confirmation, la pause,
le redémarrage et l’arrêt propre. Les requêtes de ce banc supplémentaire sont
comptées séparément dans ses rapports JSON.

### Priorités vérifiées

1. Noms privés protégés et autorisations personnelles, incluant leurs descendants.
2. Blocages personnels, y compris face à une exception présente dans une liste.
3. Exceptions de listes, sans dépendance à l’ordre des abonnements.
4. Blocages de listes.

Ces priorités comparent les règles correspondant au même nom. Si un nom est à la fois autorisé et bloqué manuellement, **Toujours autoriser**
reste prioritaire. Retirer cette autorisation réapplique le blocage. Un blocage
exact ne s’étend pas aux descendants ; `*.` exclut le domaine parent ; `||…^`
inclut le domaine et ses descendants. Une exception exacte de liste ne doit
jamais autoriser implicitement ses sous-domaines.

### Défauts trouvés et corrigés

- **Exception exacte trop large.** La version initiale pouvait annoncer un
  descendant bloqué dans le diagnostic tout en répondant NOERROR sur le réseau.
  Quatre configurations reproduisaient ce défaut. Les exceptions de listes ont
  désormais leur propre RPZ, séparée des blocages ; les règles redondantes sous
  un joker de même action sont retirées. Les quatre RPZ restent ordonnées.
- **Ancien alias CNAME en cache.** Un alias résolu avant l’ajout du blocage de sa
  cible pouvait rester accessible. Une empreinte du contenu effectif des règles
  détermine maintenant l’invalidation du cache récursif entier et l’annulation
  des requêtes en cours (`fast_reload +d`, puis `flush_zone .`). Les libellés,
  dates de téléchargement et règles redondantes ne vident pas le cache lorsque
  le contenu généré reste identique. L’essai retardé vérifie aussi qu’une ancienne
  réponse ne puisse pas repeupler le cache après la confirmation du changement.
- **Confirmation prématurée sur macOS.** Sur l’ancien moteur, les 24 changements
  alternés testés étaient confirmés avant que la requête suivante voie la nouvelle
  règle. La réponse Configure attend désormais le rechargement effectif ; une
  erreur rétablit les préférences précédentes et est remontée à l’interface.
- **Diagnostic en pause périmé.** Une modification à l’arrêt est maintenant
  compilée depuis les préférences actuelles pour la vérification locale, sans
  démarrer le service. Le démarrage suivant applique ces mêmes préférences.
- **État de liste trompeur.** Une erreur de budget total est recalculée et disparaît
  quand la source tient à nouveau dans le budget. Un cache endommagé est signalé
  comme indisponible (`FILTER_CACHE`), au lieu de disparaître silencieusement.
  L’interface ne prétend plus conserver une politique appliquée dans ces deux cas.
- **Longueur maximale.** Pendant la correction, un nom interne de la nouvelle RPZ
  dépassait la place disponible pour certaines règles valides de 220 caractères.
  Son origine a été raccourcie. Les noms maximaux, jokers inclus, sont testés sur
  DNS classique et DoH ; les noms de 221 caractères et labels de 64 sont refusés.

### Contenu du banc d’essai

Une autorité DNS locale déterministe fournit des réponses positives pour les
noms de la matrice. Une réponse négative attendue vient donc du filtrage, avec
un cas NXDOMAIN réel séparé. Le compilateur et le diagnostic sont ceux du module
Rust de production, pilotés par un protocole privé compilé seulement dans les
binaires de test. Les requêtes passent réellement par l’Unbound embarqué.

La matrice combine exhaustivement huit choix binaires et trois portées de
blocages personnels, ajoute 100 configurations imbriquées reproductibles
(graine `0x4b444e53`), puis vérifie les transitions et limites. Elle couvre :

- listes seules ou multiples, ordre inversé, liste désactivée, ajout, retrait,
  absence de première copie et désactivation globale sans arrêter le DNS ;
- conflits entre autorisations/blocages personnels et exceptions/blocages de
  listes ; domaine parent, descendants profonds, faux suffixes et punycode ;
- syntaxe Adblock DNS, hosts, domaines simples, doublons, entrées malformées et
  syntaxe non prise en charge sans approximation en une règle plus large ;
- A, AAAA, TXT et HTTPS ; UDP/TCP IPv4/IPv6 ; DoH GET/POST avec TLS et HTTP/2
  vérifiés, sans `--insecure` ;
- cache chaud, alias CNAME, changements répétés, redémarrages, 12 vagues de
  requêtes concurrentes après confirmation, réponse en vol retardée ;
- limites de sources, règles personnelles et autorisations ; budget cumulé de
  500 001 règles, rejet entier de la source excédentaire puis récupération ;
- cache de liste endommagé, échec HTTPS conservant la dernière bonne copie,
  téléchargement réel de la liste officielle AdGuard et blocage de doubleclick.net.

Un second banc appelle le **contrôleur produit complet**, via son véritable IPC,
et interroge son DNS et son DoH. Il vérifie en particulier la confirmation des
24 changements immédiats, les préférences invalides sans mutation, les edits
en pause et la persistance après arrêt/redémarrage. Ses requêtes récursives
publiques peuvent être retentées deux fois lors d’un délai réseau, mais une
mauvaise décision autorisé/bloqué échoue immédiatement. Les délais sont comptés.

Les essais installés utilisent réellement systemd/Polkit et le compte résolveur
Linux, ainsi que SCM/LocalService sous Windows et un propriétaire non
administrateur. Un processus du même propriétaire représente l’interface pour
les essais de cycle de vie ; cela ne constitue pas un test graphique natif.

### Limites de cette validation

Les scénarios constituent une couverture explicite et reproductible, sans preuve
mathématique d’absence de bogue pour toute liste ou tout réseau possible.
Le sous-ensemble DNS Adblock pris en charge reste celui de [FILTERING.md](FILTERING.md).
Le diagnostic consulte le nom demandé sans résoudre ses éventuels CNAME ; leur
filtrage effectif est vérifié par les requêtes réseau. Selon la sémantique
[RPZ d’Unbound](https://unbound.docs.nlnetlabs.nl/en/latest/topics/filtering/rpz.html),
une exception correspondant au nom demandé autorise toute sa chaîne CNAME,
y compris si une cible porte un autre nom bloqué. Une requête directe pour cette
cible reste bloquée. Ce comportement est testé avec exceptions personnelles et
de liste ; il ne faut pas confondre une exception sur l’alias et une exception
sur sa cible. Un alias bloqué reste bloqué même si sa cible est autorisée.
Après un changement de
politique, la première résolution peut être plus lente car le cache est vidé.

Les ports hauts et autorités de test ne modifient pas les DNS ni la confiance
des certificats du Mac. Les changements système nécessaires aux installateurs
sont isolés dans les VM jetables. Windows est testé en x64 sous émulation sur
Windows 11 ARM64, Linux installé sous Ubuntu 24.04 ARM64, et le moteur Linux
x86-64 sous Debian 12/QEMU. Le matériel Windows x64 et les distributions RPM
restent à qualifier. Cette validation fonctionnelle ne remplace pas l’audit
indépendant 0.5.1. Les paquets de test conservent leur signature locale/ad hoc.


## Livraison 0.8.0 — blocages personnels

MacOS, Windows et Linux portent le même numéro 0.8.0 (macOS build 20).
Mes blocages accepte un domaine exact, `*.exemple.org` pour ses descendants
sans l’apex et `||exemple.org^` pour les deux. La forme exacte `|exemple.org|`
est normalisée en domaine simple. Les doublons normalisés sont empêchés avant
l’enregistrement et dédupliqués au service. Les schémas antérieurs conservent
leurs listes et exceptions et reçoivent une liste de blocage personnelle vide.
Regex, autres positions de jokers, URL et modificateurs sont refusés ; les listes
téléchargées conservent leur sous-ensemble documenté. Aucun moteur regex n’est
ajouté aux requêtes DNS.

Priorité testée : noms privés et Toujours autoriser, blocages personnels,
puis listes. Les règles personnelles sont appliquées par une RPZ distincte ;
les noms redondants sous un joker sont retirés de la politique compilée pour
éviter les trous de correspondance par nom DNS plus précis. Les exceptions
personnelles imbriquées sont réduites de la même façon. Les trois fichiers
RPZ sont accessibles en lecture au compte du résolveur, sans accès en écriture.

| Environnement réellement exécuté | Contrôles |
|---|---|
| macOS Apple Silicon, moteur de l’app finale, ports hauts | 15 étapes de filtrage : exact/sous-domaines/Adblock, priorité sur une exception de liste, exception personnelle, protection des noms privés, DoH TLS/HTTP2, suppression/rechargement sans interruption ; DNS système et confiance des certificats inchangés |
| Windows 11 ARM64, installateur x64, service SCM réel, propriétaire non administrateur | Blocs personnels sans liste, portée des jokers, Adblock, DoH GET/POST, exception et suppression ; régression AdGuard ; démarrage actif/en pause, arrêt et fermeture forcée sans restauration automatique des DNS |
| Ubuntu 24.04 ARM64, DEB installé, systemd et compte résolveur dédiés | Blocages personnels et exceptions à chaud, règles de liste, lecture des trois RPZ sans écriture par le compte résolveur, DoH ; régression du cycle de vie et localhost conservé |
| Ubuntu 24.04 ARM64, moteur extrait du DEB, compte non privilégié | 10 étapes de filtrage sur ports hauts, dont règles personnelles sans liste et DoH |
| Debian 12 x86-64 sous QEMU, moteur extrait du DEB, compte non privilégié | Les mêmes 10 étapes de filtrage sur ports hauts ; ne constitue pas un essai d’intégration au bureau ou à systemd x64 |

Contrôles complémentaires : 35 tests Rust macOS, 41 du cœur Linux, 40 exécutés
sous Windows, 16 scénarios du modèle Swift dont migration et validation des
règles, cinq tests de formulaires JavaScript, Clippy strict et contrôles du dépôt.
L’interface desktop a été exercée via son service de démonstration explicite :
ajout, doublon, regex refusée et origine du blocage. Cet aperçu visuel ne sert
pas de preuve de résolution DNS ; celle-ci vient des moteurs réellement exécutés.

Le DMG monté est comparé à l’app source (octets, permissions et signature locale).
Le lancement graphique est exclu du test de packaging. Les autorisations
macOS et le parcours d’ouverture automatique complet restent des essais manuels.
Windows x64 matériel et Fedora/RPM ne sont pas qualifiés par ces essais.
Cette évolution ne fait pas partie de l’audit indépendant 0.5.1. Les installateurs
restent des versions de test, sans signature d’éditeur ni notarisation Apple.
Le comportement d’arrêt et les limites de protection de la section 0.7.0 restent
applicables : aucune garantie de zéro fuite hors des DNS gérés par le système.


## Livraison 0.7.0 — localhost conservé et choix du démarrage

Cette section remplace le comportement d’arrêt décrit dans l’historique 0.6.1.
MacOS, Windows et Linux portent le même numéro 0.7.0 (macOS build 19).
Désactiver, Quitter, fermeture forcée, arrêt du service et désinstallation ne
restaurent plus automatiquement les anciens DNS. Les réglages localhost et la
copie de récupération sont conservés. Seul un changement manuel ou la commande
administrateur explicite de récupération peuvent choisir un autre DNS.

Deux préférences utilisateur indépendantes sont proposées : ouvrir l’app à la
connexion et activer le DNS à l’ouverture. Le mode s’applique à la prochaine
ouverture, manuelle ou automatique, avant le lancement du moteur. Le changer ne
modifie pas l’état courant. Les sondages suivants et la reprise du contrôleur
pendant la même session ne réappliquent pas ce choix. macOS utilise SMAppService
pour l’élément d’ouverture, avec affichage de l’autorisation requise ; Windows
et Linux utilisent leur intégration Tauri existante. L’installation ne force
plus l’activation de l’ouverture automatique sur ces deux plateformes.

| Paquet final réellement testé | Résultat |
|---|---|
| macOS 26.6.2 Apple Silicon, VM, LaunchDaemon réel | 9 étapes : démarrage à la demande ; ouverture en pause sans moteur ; activation ; désactivation conservant localhost ; Quitter sans composant résiduel ; aucun redémarrage automatique ; ouverture active sans commande Start supplémentaire ; fermeture forcée conservant localhost ; nouvelle requête locale impossible après arrêt |
| Windows 11 ARM64, exécutable x64, SCM réel, propriétaire sans droits administrateur | Modes en pause et actif, activation, désactivation, Quitter, absence de redémarrage, fermeture forcée : localhost conservé, DNS précédents inchangés et aucun composant DNS restant. Une suite complète de filtrage/DoH a également passé sur le candidat 0.7.0 avant le dernier ajout d’application des DNS à l’ouverture |
| Ubuntu 24.04 ARM64, DEB et systemd/Polkit réels | Ouverture en pause et active, démarrage sans élévation, six contrôles de filtrage/DoH, Quitter et fermeture forcée : aucun retour aux anciens DNS. La vérification utilise les serveurs amont du relais systemd-resolved, pas son adresse de stub 127.0.0.53 |
| Même Ubuntu après redémarrage, sans app | Service inactif, aucun Unbound ; politique globale localhost et FallbackDNS vide ; nouvelle recherche publique refusée. Le DHCP du lien reste visible mais n’est pas choisi pour la route DNS racine |
| Debian 12 x86-64 émulé | Moteur et installateurs reconstruits ; contrôles de filtrage sur ports hauts distincts de l’intégration au bureau |

Les essais de service utilisent un processus du propriétaire représentant l’UI.
Ils ne constituent pas un parcours graphique complet ni un test de reconnexion
utilisateur avec ouverture automatique sur chaque bureau. Le formulaire desktop
réel a été vérifié avec un service de démonstration explicitement simulé : les
deux interrupteurs sont indépendants. Les 15 scénarios du modèle Swift incluent
la sauvegarde indépendante du mode d’ouverture sans changer le moteur courant.

Contrôles : 32 tests Rust macOS, 38 du cœur Linux, 37 exécutés dans Windows,
16 tests des adaptateurs Linux (dont maintien de la politique au stop et respect
d’une modification administrateur), quatre tests de formulaire JavaScript,
Clippy strict, cohérence des versions et vérifications du dépôt de développement.

Le DMG monté est comparé à l’app source : contenu, permissions et signature locale.
Le lancement graphique est omis dans cette vérification de packaging. Les
dialogues macOS à mot de passe et l’autorisation d’élément d’ouverture restent
à exercer dans la session utilisateur. Les signatures d’éditeur et la
notarisation restent absentes ; Windows x64 matériel, Fedora/RPM et les autres
bureaux Linux ne sont pas qualifiés par ces essais.

La politique systemd-resolved persistante est conservée après retrait. Voir
README.md pour son emplacement et la récupération manuelle. Ce comportement DNS
ne coupe pas les connexions existantes et n’intercepte pas les navigateurs/VPN
avec leur propre DNS ni toutes les routes spécifiques par domaine. Il ne doit
pas être présenté comme un pare-feu global ou une garantie de zéro fuite.
Ces changements ne sont pas couverts par l’audit indépendant 0.5.1, conservé figé.

## Livraison 0.6.1 — arrêt complet avec l’app, 27 octobre 2026

La version 0.6.1 est commune aux trois OS (macOS build 18). **Quitter** attend
la restauration des DNS précédents et l’arrêt du moteur, de la garde et du
contrôleur avant de fermer l’interface. Fermer une fenêtre laisse l’app dans
la barre de menus ou la zone de notification. Une fermeture forcée est détectée
par l’identité du processus (PID, propriétaire et date de création).

Le service macOS utilise un socket launchd réservé au propriétaire, sans
RunAtLoad ni KeepAlive. Windows passe en démarrage à la demande ; le propriétaire
dispose uniquement des droits SCM de démarrage et de lecture nécessaires.
Linux désactive le démarrage au boot et installe une règle Polkit limitée au
démarrage de cette unité par ce propriétaire. Les mécanismes de reprise après
panne restent disponibles pendant la session de l’app. Les installations
antérieures doivent être mises à jour, pas seulement leur interface.

| Environnement 0.6.1 | Vérification du cycle de vie |
|---|---|
| macOS 26.6.2 Apple Silicon, VM dédiée, vrai LaunchDaemon | Installation à la demande et socket 0600 appartenant au propriétaire ; ouverture sans nouvelle autorisation administrateur ; DNS fonctionnel ; Quitter ; tous les composants arrêtés ; pas de redémarrage automatique ; réouverture ; fermeture forcée et arrêt complet |
| Windows 11 ARM64, app x64 sous émulation, vrai service SCM | Après installation, parcours complet avec le jeton du propriétaire sans droits administrateur : démarrage à la demande ; vraie liste AdGuard, DNS et DoH GET/POST vérifiés ; exceptions ; Quitter et restauration réseau ; aucun processus DNS restant ni redémarrage ; réouverture ; fermeture forcée |
| Ubuntu 24.04 ARM64, DEB final, vrai systemd et Polkit | Service désactivé au boot ; démarrage par le propriétaire non privilégié sans dialogue ; six contrôles de filtrage et DoH ; Quitter ; DNS précédents restaurés ; aucun contrôleur/garde/moteur restant ni redémarrage ; réouverture ; fermeture forcée |
| Debian 12 x86-64 émulé, conteneur, moteur final | Six contrôles de filtrage et DoH sur ports hauts, sous un utilisateur non privilégié. Ce test ne qualifie pas systemd ni un bureau graphique x86-64 |

Les essais de durée de vie emploient les API utilisées par l’interface et un
processus du même propriétaire représentant l’app. Ce sont des tests de vrais
services installés, sans pilotage graphique natif. Les 14 scénarios Swift du
modèle vérifient aussi qu’un échec de restauration garde l’interface ouverte
et qu’une fermeture attend la confirmation du service. Un délai de rechargement
des grandes listes sous Windows a été ajusté, en conservant une borne inférieure
au délai de la garde. Les contrôles passent sur le paquet reconstruit.
Sous Windows, un objet de processus terminé peut subsister tant qu’un tiers
conserve un handle : la détection vérifie explicitement l’état vivant du
processus, en plus du propriétaire et de sa date de création.

Contrôles de code : 32 tests Rust macOS, 37 tests du cœur desktop sous Linux
et 36 exécutés réellement sous Windows, Clippy strict
pour macOS/Linux/Windows, quatre tests JavaScript de formulaire, cohérence des
versions et vérifications du dépôt de développement. Les paquets Windows x64 et Linux
ARM64/x86-64 sont reconstruits. Le DMG est monté et comparé à l’app source,
signature locale et permissions comprises ; le lancement graphique est omis
dans ce contrôle de packaging et les dialogues macOS à mot de passe ne sont
pas qualifiés par le test en VM utilisant sudo sans mot de passe.

Les changements 0.6.0/0.6.1 restent **hors du périmètre de l’audit indépendant
0.5.1**, dont les rapports sont conservés sans réécriture. Windows x64 matériel,
Fedora/RPM et les autres bureaux Linux restent à qualifier. La signature
d’éditeur et la notarisation restent absentes. La restauration des DNS peut
permettre de continuer à naviguer après Quitter ; la preuve de l’arrêt porte
sur les processus et ports, pas sur une coupure d’Internet.

Preuves locales : `evidence/ui-lifecycle-linux.json`,
`evidence/ui-lifecycle-windows.json`, `evidence/filtering-linux-x86_64-061.json`,
`../dns-personnel-macos/evidence/ui-lifecycle-macos.log` et
`../dns-personnel-macos/evidence/power-integration.json`.

## Livraison 0.6.0 — filtres et exceptions, 27 octobre 2026

La version produit est 0.6.0 sur les trois OS (macOS build 17). Elle conserve
les correctifs de l’audit 0.5.1 (rapport non inclus).
**Le nouveau filtrage n’est pas couvert par cet audit indépendant.** Les essais
supplémentaires ci-dessous vérifient son fonctionnement et des limites de sécurité
ciblées ; ils ne constituent pas une certification de sécurité.

Le même module Rust compile les listes en RPZ Unbound pour macOS, Windows et
Linux. La fonction est désactivée par défaut. Son contrat de compatibilité,
les exceptions, les budgets et la confidentialité sont dans [FILTERING.md](FILTERING.md).

| Environnement 0.6.0 réellement exécuté | Résultat |
|---|---|
| macOS 27 Apple Silicon, processus utilisateur, ports hauts, masque launchd 077 | 11 étapes : démarrage sans filtrage puis activation à chaud ; A/AAAA/HTTPS/TXT, descendants, TCP/IPv6 ; exceptions importées et personnelles ; domaines privés et sonde système protégés ; DoH GET/POST avec TLS et HTTP/2 vérifiés ; vraie liste AdGuard DNS ; mise à jour en échec conservant le cache ; DNS système inchangés ; permissions des politiques et caches |
| Windows 11 ARM64, app x64 sous émulation, installateur final et vrai service SCM | 7 étapes : installation et préférences conservées ; téléchargement de la liste officielle, A/AAAA/HTTPS bloqués ; DoH GET/POST avec TLS/HTTP/2 vérifiés ; exception et retrait ; sonde protégée ; désactivation du filtrage ; PID du contrôleur stable. Préférences originales restaurées |
| Ubuntu 24.04 ARM64, contrôleur utilisateur sur ports hauts | 6 étapes : activation à chaud, réponses bloquées, sonde protégée, exception via IPC v2, DoH vérifié, activité avec source du blocage et PID stable |
| Ubuntu 24.04 ARM64, DEB 0.6.0 installé sur 0.5.1, vrai service systemd et compte Unbound séparé | 6 étapes : liste AdGuard réelle et A/AAAA/HTTPS ; droits de lecture sans écriture sur les politiques ; DoH vérifié ; exception prioritaire ; retrait, sonde et arrêt du filtrage ; contrôleur stable. Préférences originales restaurées |
| Debian 12 x86-64, conteneur sous QEMU sur ARM64, compte nobody, moteur final | 6 étapes sur ports hauts : activation à chaud, A/AAAA/HTTPS/TXT et descendants, sonde, exception via IPC v2, DoH vérifié, source du blocage dans l’activité et PID stable. Aucun DNS système ni magasin de confiance modifié |

Preuves structurées locales : `../dns-personnel-macos/evidence/filtering-integration.json`,
`evidence/filtering-windows.json`, `evidence/filtering-linux.json`,
`evidence/filtering-linux-service.json`, `evidence/filtering-linux-x86_64.json`.
Les listes officielles étant vivantes, les nombres de règles varient entre les
essais (environ 183 000 règles prises en charge pendant cette validation).

Les essais ont trouvé et fait corriger deux défauts d’intégration : le module
`respip` doit être chargé même avant la première activation du filtrage, car
`fast_reload` ne remplace pas la chaîne des modules ; les politiques générées
doivent être lisibles par le compte restreint d’Unbound (ACL Windows ciblées,
traversée du dossier macOS malgré umask 077). Les scénarios ont été rejoués après
correction. Les clés de contrôle et jetons IPC restent privés.

Contrôles de code : 31 tests Rust macOS, 36 tests du cœur desktop sur macOS et
Linux ; Clippy strict pour macOS, Linux et la cible Windows ; 4 tests de formulaire
JavaScript ; syntaxe Python/JavaScript et cohérence centrale des versions. Le
build macOS vérifie aussi le Swift et ses ressources FR/EN. Les vérifications du
dépôt de développement ont été exécutées.

L’interface desktop a été parcourue en navigateur à 900 × 720 avec le vrai code
de l’interface et un service de test explicitement simulé : formulaires de listes,
URL refusées, doublons, vérification, déblocage et exception. La capture
`evidence/filtering-ui-fixture.jpg` utilise des données de test et ne prouve pas
le routage DNS. Les essais système du tableau apportent cette preuve distincte.

Paquets construits : app/DMG macOS Apple Silicon ciblant macOS 26 minimum,
installateur Windows x64, DEB/RPM Linux ARM64 et x86-64 (ce dernier compilé avec
un sysroot Debian 12). Le DMG a été monté et sa copie comparée sur 68 fichiers,
permissions et signature locale ; ce contrôle a omis le lancement graphique et
ne rejoue pas l’installation 0.6.0 sous macOS 26. Les signatures d’éditeur et la
notarisation restent absentes. Windows sur processeur x64, un bureau graphique
Linux 0.6.0, Fedora/RPM et les dialogues macOS à mot de passe restent à qualifier.
Le conteneur Debian vérifie le moteur x86-64, pas l’installation complète sur un
bureau Debian. Les réserves de l’audit 0.5.1 restent dans son rapport figé.

## Historique — portage 0.5.0

Validation effectuée le 26 octobre 2026. Cette livraison reprend les fonctions de
l’application macOS 0.4.2 ; les intégrations du système sont réécrites pour
Windows et Linux. Le moteur et l’interface macOS déjà livrés restent disponibles
dans le projet frère.

La numérotation produit est désormais commune : macOS est aussi distribué en
0.5.0 (build 15), avec ses fonctions natives et compatibilités de service
conservées. Le numéro central `../korben-dns-version.json` et son contrôleur
`../korben_dns_version.py --check` empêchent une divergence des manifestes et
lockfiles lors des constructions officielles. Les résultats Windows/Linux
ci-dessous restent ceux des paquets effectivement testés ; cet alignement ne
prétend pas rejouer leur qualification.

## Parité fonctionnelle

| Fonction | Windows | Linux |
|---|---|---|
| Icône de notification, mascotte, bouton avec attente immédiate | Oui | Oui |
| Français selon la langue de l’OS, anglais sinon | Oui | Oui |
| Récursion Unbound sans résolveur tiers, DNSSEC, cache et prefetch | Oui | Oui |
| Racine locale vérifiée DNSSEC + ZONEMD, renouvellement et expiration | Oui | Oui |
| DNS local UDP/TCP, IPv4/IPv6, test du routage réel du système | Oui | Oui |
| Service avant ouverture de session, pause conservée, reprise après panne | SCM | systemd |
| Application et restauration des réglages DNS antérieurs | Oui | Oui |
| Partage LAN facultatif et limité au sous-réseau privé | Oui | Oui |
| Extensions privées, plusieurs IPv4/IPv6, refus des doublons | Oui | Oui |
| Activité temporaire, filtre et effacement, sans historique sur disque | Oui | Oui |
| DoH local HTTP/2 GET/POST, certificat local et aide Firefox | Oui | Oui |
| Ouverture de l’interface à la connexion, réparation, retrait, diagnostic | Oui | Oui |

Le DoH reste sur la boucle locale. Le partage réseau ne crée pas de résolveur
public. Aucun fournisseur récursif externe, cache de réponses tiers ou réseau P2P
n’est ajouté.

## Exécutions réelles

| Environnement | Vérification | Résultat |
|---|---|---|
| Windows 11 ARM64 dans une VM dédiée, exécutables x64 sous émulation Windows | Installation NSIS, mise à jour conservant réglages et certificat, service, DNS public et DNSSEC invalide, racine altérée et ZONEMD non signé refusés, routage OS, DoH vérifié, domaines privés, activité, pare-feu LAN, pause, reprise après arrêt brutal | 17 contrôles système |
| Même Windows, interface réelle | Retrait puis première installation depuis le bouton, attente immédiate, activation confirmée, réglages contenus dans un écran 800 × 600, consentement Windows pour l’autorité locale, certificat autorisé et test DoH TLS/HTTP/2 réussi dans l’interface | Contrôle manuel |
| Ubuntu 24.04 ARM64 dans une VM dédiée | Installation du paquet DEB et intégration réelle DNS/DoH/système/LAN/activité/pause/reprise | 21 contrôles réussis |
| Même Ubuntu, paquet installé et WebKitGTK réel | Parcours français et anglais, 5 pages, formulaire privé, doublon, erreur localisée, activité réelle, DoH, confirmation du routage OS | 13 contrôles réussis par langue |
| Même Ubuntu | Autorité système, import/retrait NSS Firefox, retrait du service, retrait du paquet après celui du service, réinstallation | 6 contrôles réussis |
| Debian 12 x86-64 sous émulation dans un conteneur dédié, utilisateur non privilégié et ports hauts | Moteur final, récursion/DNSSEC/racine, DoH GET et POST vérifié, IPv4/IPv6 privées, activité, pause | 7 contrôles réussis |

Les résultats structurés sont conservés dans le dossier local `evidence/`, exclu
des installateurs. Les tests Windows ne transmettent que leurs résultats et les
réponses à des domaines de test explicites, sans journal de navigation.

Les composants C Linux livrés ne contiennent plus de chemin RPATH/RUNPATH vers
les dossiers de compilation. Le manifeste SHA-256 du moteur est contrôlé avant
installation. Les paquets comprennent les licences et la provenance des sources
épinglées.

## Contrôles du code

- Cœur Rust portable : 12 tests réussis.
- Non-régression Rust du projet macOS partagé : 15 tests réussis.
- Validation des noms et doublons de l’interface : 2 tests réussis.
- Adaptateurs réseau Linux simulés : 6 tests réussis.
- Formatage Rust et syntaxe JavaScript vérifiés.
- Dépôt de développement : contrôles réussis
  (1 007 tests réussis, 2 ignorés, aucune erreur, puis 39 évaluations réussies).

## Différences de plateforme et limites

Les fonctionnalités sont portées ; cette validation ne signifie pas que toutes
les versions de Windows, distributions Linux, cartes réseau ou VPN sont déjà
qualifiées. Windows x64 natif, Windows 10, les bureaux Linux supplémentaires et
Fedora/RPM doivent encore être exécutés sur leurs propres environnements. Les
paquets RPM sont construits ; leur installation complète n’a pas été testée sur
Fedora. L’interface x86-64 Linux a été compilée et ses dépendances contrôlées ;
les parcours graphiques automatisés ont été exécutés sur ARM64.

Une session graphique, systemd et Polkit sont requis sur Linux. Selon le bureau,
un hôte d’icônes AppIndicator doit être disponible. Si aucune zone de notification
n’est disponible, la fenêtre reste accessible par le lanceur. Les événements de
clic d’icône ne sont pas uniformément disponibles sous Linux ; le menu de l’icône
reste proposé lorsque le bureau le prend en charge.

La validation TLS/HTTP/2 du DoH est réelle. L’import dans une base NSS est testé
sur Linux ; Firefox n’a pas été piloté de bout en bout sur ces deux nouveaux OS.
Après autorisation de l’autorité locale, l’interface demande clairement de quitter
complètement Firefox et de le rouvrir. Le DNS système fonctionne sans cette étape.

Unbound Windows utilise son moteur Winsock natif, limité à 64 événements ; les
budgets sont adaptés à un ordinateur et un petit LAN. Sans adresse source IPv6
publique disponible, la récursion Windows utilise IPv4 ; `::1` et les réponses
AAAA restent disponibles. Un changement de disponibilité est détecté.

Les installateurs sont des versions de test non signées. Le service et Unbound
Windows tournent actuellement sous LocalSystem. La réduction de leurs privilèges,
la signature d’éditeur et un audit indépendant restent nécessaires avant une
diffusion grand public. Aucun programme ne peut garantir de ne jamais planter ;
les tests vérifient ici une reprise automatique et la restauration des DNS.

## Références des choix de plateforme

- [Unbound — validation DNSSEC](https://unbound.docs.nlnetlabs.nl/en/latest/developer/libunbound-tutorial/dnssec-validate.html).
- [Domaine de test DNSSEC invalide documenté par Cloudflare](https://developers.cloudflare.com/dns/dnssec/troubleshooting/)
  (requête envoyée à notre résolveur, sans utiliser un résolveur Cloudflare).
- [curl — traitement des informations de révocation absentes](https://curl.se/docs/manpage.html#--ssl-revoke-best-effort) :
  le test Windows accepte l’absence de CRL de l’autorité locale tout en conservant
  la vérification de chaîne et du nom, sans désactiver TLS.
- [Tauri — installateurs Windows](https://v2.tauri.app/distribute/windows-installer/)
  et [zone de notification](https://v2.tauri.app/learn/system-tray/).
