# KORBEN DNS — Windows et Linux

Portage de l’application macOS vers Windows et Linux, version 0.8.31. L’interface
est construite avec Tauri 2 et les composants sensibles restent dans un service
Rust séparé. Le moteur Unbound, la validation de la racine, les zones privées et
l’observation temporaire reprennent les mêmes règles que la version macOS.

Le numéro produit est commun aux trois OS et défini dans
`../korben-dns-version.json`. Après modification de ce fichier, exécuter
`python3 ../korben_dns_version.py --sync`, puis `--check` pour contrôler les
manifestes et lockfiles. Les constructions officielles, la préparation du moteur
et la création des ZIP refusent des versions divergentes. La version macOS
correspondante reste une application native SwiftUI/AppKit.

La 0.8.6 masque la configuration DoH, les actions de certificat et l’aide Firefox
dans l’interface. Le DNS du système reste l’accès principal ; les fonctions du
moteur et les anciennes installations DoH restent compatibles.

## Fonctionnement

Le démarrage ne dépend pas du téléchargement HTTPS de la racine. Le moteur
utilise une copie en cache après vérification DNSSEC et ZONEMD hors ligne, ou
effectue une récursion directe avec l’ancre DNSSEC embarquée. Il doit répondre
avec une validation DNSSEC réussie avant de configurer les DNS du système.
La copie racine est ensuite actualisée en arrière-plan, sans assouplir les
contrôles TLS. Une panne de ce téléchargement ne coupe pas un moteur fonctionnel.
Cela évite notamment qu’une installation déjà configurée sur localhost attende
un contrôle de révocation de certificat qui a lui-même besoin de DNS.

La 0.8.29 généralise la **restauration automatique des DNS du réseau à la
désactivation et à la fermeture (`Quitter`)** sur Windows et Linux, affiche
dynamiquement le **DNS actuel** (`Current DNS`) réellement configuré sur la
machine, et **refuse de démarrer sans toucher aux DNS du système** si le port
DNS 53 est occupé, bloqué par un filtre local (`10013`) ou bloqué par le FAI /
réseau. Sur Windows, le service interroge la table WFP en lecture seule pour
nommer localement le filtre ou programme responsable (par exemple *NordVPN DNS
Leak Protection*), sans jamais exporter ce nom dans les diagnostics ni contourner
le pare-feu d’un VPN. Sur Linux, lorsque `NetworkManager` est actif mais laisse
les cartes physiques `unmanaged` (cas fréquent sous Ubuntu 24.04 avec `netplan` /
`systemd-networkd`), l’auxiliaire bascule automatiquement sur `systemd-resolved`.
Les réglages de relais HTTPS restent masqués dans l’interface tant qu’aucun
relais officiel n’est disponible.

La 0.8.12 partage la vérification allégée des grosses listes de filtrage. Le
secours DNS over TLS ajouté à macOS n’est pas proposé sur Windows et Linux. Les
types de préférences sont compilés en commun ; cela ne constitue pas une prise
en charge fonctionnelle.

La 0.8.11 conserve le moteur local, le cache et les noms privés lorsqu’un
contrôle direct confirme un accès aux autorités refusé ou indisponible.
Les nouveaux contrôles réseau continuent toutes les quinze secondes sans
redémarrage répété du moteur. Une mesure incomplète est retentée rapidement,
indépendamment du délai de protection d’un véritable essai de transport.
L’interface distingue ce cas d’un moteur local en panne et ne désigne pas
un opérateur ou un VPN comme responsable sans preuve. Aucun changement de
transport ne peut réparer à lui seul un réseau qui refuse UDP et TCP 53.

La 0.8.10 compare les transports vers les autorités après une panne générale
confirmée. Si plusieurs autorités répondent en TCP alors qu’UDP échoue, un essai
en place conserve le cache positif et exige deux réponses récursives DNSSEC
indépendantes avant de retenir le choix. Un échec restaure le mode précédent ;
un changement réel de route réévalue le transport.
Un retour vers UDP est également vérifié si le comportement du réseau change
sans changement d’adresse, avec deux délais d’essai indépendants pour éviter
les bascules répétées. Les filtres, noms privés,
clients UDP et l’écoute IPv6 restent actifs. Le moteur local seul ne suffit
plus à afficher « prêt ». Les diagnostics détaillent les échanges fixes
d’infrastructure, sans historique de navigation. Aucun résolveur tiers n’est
utilisé si le réseau bloque UDP et TCP 53.

La 0.8.9 vérifie quatre domaines aux autorités différentes, avec repli local TCP
si UDP ne répond pas. L’échec des seuls domaines d’exemple ne suffit plus à
déclarer une panne générale. Un succès indépendant empêche une reconnexion
globale ; les contrôles partiels ne purgent pas le cache et restent espacés.
Seuls les SOA de contrôle sont invalidés. Les filtres et noms privés sont
respectés, sans contournement. Les changements réseau inutilisés ne provoquent
plus de reconnexions sur Unix ; les délais de contrôle sont séparés des pannes
DNS, et les commandes facultatives du journal ne font plus quitter le service.
La configuration commune désactive aussi `discard-timeout`, qui abandonnait
silencieusement les réponses UDP après 1,9 seconde alors que la récursion
pouvait finir correctement. Les limites de ressources et DNSSEC sont conservées.

La surveillance 0.8.8 distingue les erreurs DNS des commandes de contrôle
indisponibles. Ces dernières ne déclenchent ni reconnexion ni purge de cache.
Les échecs limités à un domaine sont affichés comme contrôles partiels, sans
promettre un redémarrage global. Le diagnostic synthétique conserve les compteurs
de reprise et mesure les sondes fixes à la demande, sans historique de navigation.

Le contrôle de santé partagé 0.8.7 détecte aussi une panne de récursion alors
que le moteur répond encore localement. Il vérifie les SOA DNSSEC de trois
domaines publics réservés aux exemples, en invalidant leurs zones en cache,
dans une tâche séparée. Une réponse de la racine ou d’un TLD ne suffit plus.
Les échecs et les informations d’autorités injoignables sont nettoyés de façon
bornée lors d’une reprise tardive du réseau. Un échec limité à un domaine est
signalé sans redémarrage global. Deux contrôles complets en échec provoquent
une recréation du moteur en place, avec des tentatives espacées si la panne
persiste. Aucun résolveur tiers ou assouplissement DNSSEC n’est ajouté.

- Bouton d’activation immédiat avec état d’attente, icône dans la zone de
  notification, réglages simples et mascotte KORBEN DNS.
- Interface française lorsque la première langue de l’OS est le français,
  anglaise dans les autres cas. Aucun réglage de langue supplémentaire.
- Unbound récursif sur `127.0.0.1` et `::1`, UDP et TCP 53, sans résolveur tiers.
  Cache local et préchargement des réponses proches de leur échéance.
- Copie locale de la racine : chaîne DNSSEC, ZONEMD obligatoire, numéros de série,
  échéance des signatures et renouvellement contrôlés. Une copie expirée n’est
  jamais prolongée artificiellement. Le retour à la récursion normale reste
  possible si les autorités racines sont joignables.
- Restauration automatique des DNS du réseau à la désactivation et à la fermeture
  (`Quitter`) ; affichage du **DNS actuel** et test distinct du moteur local et du
  chemin réellement utilisé par le système. Les VPN qui imposent leur propre DNS
  sont signalés par ce test.
- **Cohabitation Linux avec NetBird (sans `systemd-resolved`)** : NetBird crée
  son interface WireGuard (`wt0`) hors NetworkManager et réécrit directement
  `/etc/resolv.conf`. Pour qu’il relaie automatiquement vers `127.0.0.1` (KORBEN
  DNS) tout ce qui ne relève pas de son réseau privé, lancez une fois après
  l’activation de KORBEN DNS :
  `netbird down && sudo cp /run/NetworkManager/resolv.conf /etc/resolv.conf && netbird up`.
  KORBEN DNS détecte automatiquement NetBird et confirme que le trafic système
  passe bien par le moteur local.
- Service à la demande, lié au processus de l’app. Désactiver ou quitter arrête
  le moteur, retire les règles locales (y compris les filtres WFP KORBEN DNS sous
  Windows) et rétablit automatiquement les DNS précédents du réseau, sans boîte
  de dialogue supplémentaire. Une restauration manuelle de secours reste
  disponible dans *Aide et à propos* (et sur l’accueil si localhost reste actif
  à l’arrêt). Une fermeture forcée est détectée et arrête aussi la session. Aucun
  moteur ne démarre au boot. Fermer la fenêtre garde l’app dans la zone de
  notification. La reprise après panne du contrôleur reste active pendant la session.
- Partage LAN facultatif : écoute sur les adresses IPv4 privées des interfaces
  physiques, accès limité au sous-réseau privé correspondant, UDP/TCP 53. Aucune
  écoute sur une adresse publique ou générique. Pas de DoH sur le LAN.
- Extensions privées, noms et plusieurs adresses IPv4/IPv6 par nom. Doublons
  normalisés refusés dans le formulaire, sans erreur globale ni changement du DNS.
- Activité facultative : au plus 200 réponses réelles en mémoire, effacées après
  cinq minutes ; filtre et effacement. Aucun historique de requêtes sur disque.
- Filtres DNS facultatifs : listes AdGuard DNS, domaines et hosts, mises à jour
  automatiques, exceptions prioritaires et déblocage depuis le diagnostic ou
  l’activité. Voir [FILTERING.md](FILTERING.md) pour la syntaxe et les limites.
- Diagnostic local : état, compteurs, indicateurs de route et résultats des sondes
  fixes. Ni adresses des DNS configurés, ni noms d’interfaces, ni activité, ni
  messages libres du service. Les cibles des sondes restent visibles.

Le DoH chiffre le trajet entre une application et ce résolveur local. La
récursion directe vers les serveurs faisant autorité ne bénéficie pas d’un
chiffrement universel. DNSSEC authentifie les données signées, sans chiffrer les
requêtes. Aucun cache tiers prérempli et aucune synchronisation P2P ne sont ajoutés.

## Installation

Windows : ouvrir l’installateur `x64-setup.exe`, puis KORBEN DNS. Le premier clic
sur « Activer le DNS » demande l’autorisation Windows pour installer le service.
WebView2 est installé au besoin par l’installateur. Les réglages sont conservés
pendant une mise à jour. Le retrait de l’application ne restaure pas les DNS :
si nécessaire, rétablir les DNS du réseau **avant** de désinstaller.

Debian/Ubuntu : ouvrir le `.deb` avec le gestionnaire de logiciels, ou utiliser
`sudo apt install ./KORBEN-DNS-0.8.29-Linux-x86_64.deb` (`arm64` sur Linux ARM64).
Fedora et distributions compatibles RPM : installer le `.rpm` avec le gestionnaire
de paquets. Le premier clic d’activation affiche la demande d’autorisation Polkit.
Une session graphique, systemd et une connexion Internet sont nécessaires.

Les paquets sont des versions de test non signées. Voir `VALIDATION.md` pour les
plateformes réellement exécutées et les limites de validation. La présence d’un
paquet RPM ne constitue pas une validation sur toutes les distributions RPM.

### DNS du système

Le DNS du système fonctionne sans installer de certificat. Pour utiliser ce
chemin dans un navigateur, choisir le DNS du système dans ses préférences.
La configuration DoH n’est plus proposée dans l’interface. Les modules internes
restent présents pour la compatibilité avec les installations antérieures.

## Construction

Construire depuis ce dossier, en conservant le dossier frère
`../dns-personnel-macos` : ses modules Rust et son ancre racine sont partagés.
Rust 1.89 ou plus récent, Node 18 ou plus récent, Python 3 et GnuPG sont requis.
Les dépendances Rust et npm sont verrouillées. Les six archives C sont épinglées
par SHA-256 : OpenSSL, libevent, nghttp2, Unbound, ldns et curl (Windows).
Unbound et ldns doivent en outre porter la signature de publication NLnet Labs,
et curl celle de Daniel Stenberg, avec empreintes complètes imposées.
`provenance.json` et les licences sont inclus dans le moteur.

Sur Ubuntu 24.04, installer les dépendances de compilation usuelles :

```sh
sudo apt install build-essential pkg-config curl ca-certificates python3 gnupg \
  perl autoconf automake libtool cmake libssl-dev libgtk-3-dev \
  libwebkit2gtk-4.1-dev libayatana-appindicator3-dev librsvg2-dev patchelf
python3 scripts/build.py --target linux --work ~/.cache/korben-dns/build-linux
```

Pour Windows x64, depuis une machine Linux de compilation, ajouter MinGW-w64,
NSIS et LLVM (`sudo apt install mingw-w64 nsis clang llvm lld`), puis :

```sh
python3 scripts/build.py --target windows --work ~/.cache/korben-dns/build-windows
```

Le dossier `--work` doit appartenir à votre compte et n’être inscriptible ni par
le groupe ni par les autres ; les dossiers absents du chemin sont créés en mode
0700. Aucun élément du chemin ne peut être un lien symbolique. Chaque dossier
parent doit appartenir à root ou à votre compte et n’être inscriptible ni par le
groupe ni par les autres, sauf s’il porte le sticky bit, comme `/tmp`, et que
l’élément suivant vous appartient.

Unbound Windows utilise son moteur d’événements Winsock natif ; la variante
libevent ne sait pas enregistrer ses événements internes Windows. Les exécutables
C Windows sont liés statiquement. Le portage GUI GNU/NSIS doit être vérifié sur
Windows à chaque livraison : ce chemin de compilation croisée n’est pas le
chemin MSVC standard de Tauri.

Le moteur Winsock d’Unbound a une limite native de 64 événements par processus.
Le portage réserve les emplacements nécessaires aux interfaces locales et au
contrôle : 24 sockets UDP sortantes et quatre connexions TCP dans chaque sens,
avec multiplexage des requêtes DoH HTTP/2. Ces budgets diffèrent de ceux d’Unix
pour éviter de saturer le moteur Windows ; ce prototype vise un usage personnel
et un petit réseau local.
Le délai d’abandon UDP de 1,9 seconde est désactivé sous Windows : une première
résolution récursive peut être plus longue, notamment sous émulation x64. Les
bornes de la récursion et du nombre de requêtes restent actives.
Windows utilise IPv4 pour joindre les autorités lorsqu’aucune adresse source IPv6
publique n’est disponible. L’écoute locale `::1` et les réponses AAAA sont conservées.
Un changement de disponibilité du transport est détecté automatiquement.

`scripts/cross_linux.py` est le chemin utilisé pour Linux x86-64 depuis la VM
ARM de développement. `--sysroot` désigne le sysroot Debian 12 amd64 préparé à
part, dont le script rend relatifs les liens symboliques absolus : il doit
contenir `etc/debian_version`, `usr/include` et `usr/lib/x86_64-linux-gnu`, et
sa racine doit être inaccessible au groupe et aux autres (mode 0700). `--work`
désigne le dossier de travail. Les deux suivent les règles de `--work`
ci-dessus, mais seul le dossier de travail est créé s’il manque. Ils ne doivent
ni se chevaucher, ni chevaucher le dossier `prototypes/` des sources, ni être
votre dossier personnel ou le contenir. Le script installe la CLI Tauri dans
`<work>/tauri` avec `npm ci --ignore-scripts`, depuis `package.json` et
`package-lock.json` du projet ; le `node_modules` des sources n’est pas utilisé.

```sh
python3 scripts/cross_linux.py --sysroot ~/.cache/korben-dns/amd64-sysroot \
  --work ~/.cache/korben-dns/cross-linux
```

Une compilation native x86-64 reste préférable pour les contributeurs. Ne pas
lancer simultanément deux constructions dans le même dossier : `stage/engine`
appartient à une seule cible à la fois.

Après regroupement des installateurs dans `dist/windows`, `dist/linux-x86_64` et
`dist/linux-arm64`, `python3 scripts/package_release.py` produit trois ZIP avec
instructions français/anglais, empreintes SHA-256 et rapport de validation.

## Architecture et sécurité

`ui/` ne dispose ni d’un shell, ni d’un accès fichier arbitraire, ni d’un accès
réseau Web. Les commandes Tauri exposent des actions fermées. L’utilisateur
ordinaire communique avec son contrôleur par une capacité aléatoire de 256 bits,
accessible uniquement à son compte et aux administrateurs ; protocole borné,
réponses bornées, refus des champs inattendus. Le contrôle Unbound utilise un
autre canal TLS mutuellement authentifié, limité à la boucle locale.

Linux : compte `korben-dns` pour Unbound, contrôleur systemd, chemins fixes
`/opt/korben-dns`, `/var/lib/korben-dns` et `/run/korben-dns`. Windows : service SCM
`KorbenDNS`, fichiers programme dans le dossier système Program Files, état
protégé dans ProgramData, propriétaire identifié par SID. Le service Windows et
son moteur tournent actuellement sous LocalSystem ; leur réduction de privilèges
reste un point de durcissement avant une version de production.

Les réglages DNS antérieurs sont sauvegardés avant mutation. La restauration
explicite compare les réglages courants aux valeurs appliquées pour préserver
les changements ultérieurs. Une écriture non confirmée sur un adaptateur Windows
ou un profil NetworkManager conserve la sauvegarde pour une nouvelle tentative.
Les règles de pare-feu créées portent un groupe propre à l’application. Le partage
est fermé par défaut ; une redirection de ports ou un proxy créé séparément sur
le réseau reste sous le contrôle de l’administrateur du réseau.

Le manifeste du moteur vérifie les tailles et SHA-256 et refuse les fichiers
supplémentaires, liens et fichiers spéciaux. Il détecte les paquets incomplets ;
il ne remplace pas une signature d’éditeur authentifiant la livraison. Ce prototype
n’a pas encore fait l’objet d’un audit de sécurité indépendant.

## Tests

```sh
cargo test -p korben-dns-core
npm test
python3 -m unittest discover -s tests -p network_test.py
```

Le test `tests/runtime_bootstrap.py` utilise le contrôleur portable compilé et
un moteur Unbound natif sous Unix, sur des ports temporaires, sans modifier les
DNS du système. Il couvre l’absence de racine en cache avec un échec HTTPS
injecté, les nouvelles tentatives, la promotion d’une racine réellement vérifiée,
le téléchargement qui se termine après un arrêt et le démarrage en pause :

```sh
rapports=$(mktemp -d)  # dossier privé, mode 0700
python3 tests/runtime_bootstrap.py --cli /chemin/dns-personnel \
  --engine /chemin/moteur --evidence "$rapports/bootstrap-results.json"
```

Cette injection ne reproduit pas le fonctionnement de Schannel : la validation
Windows doit aussi exercer le service SCM dans une machine jetable, avec les DNS
sur localhost, sans cache racine, puis avec le téléchargement indisponible.

Les tests système `tests/linux_integration.py` et `tests/windows_smoke.ps1`
modifient les DNS **dans les machines de test jetables uniquement**.
`tests/native_ui.py` pilote la véritable interface WebKit Linux via WebDriver.
Le serveur de transfert de test écoute uniquement sur la boucle locale, exige un
identifiant de session pour les résultats et ne fait pas partie de l’application.

Le code propre de cette distribution est proposé sous PolyForm Noncommercial
1.0.0 (`LICENSE`). Les droits Apache antérieurs restent valables ; voir
`LICENSING.md`. Les noms KORBEN et la mascotte
restent des éléments de marque de leur titulaire ; les composants tiers gardent
leurs licences, incluses dans les paquets.

## Démarrage, restauration automatique et port 53 bloqué — 0.8.29

L’ouverture à la connexion et le mode DNS à l’ouverture sont deux préférences
indépendantes. Le mode s’applique une seule fois par session de l’interface,
par une demande IPC authentifiée, avant le lancement du moteur. Les reprises
du contrôleur pendant la même session conservent l’état demandé par l’utilisateur.

Depuis la **0.8.29**, désactiver le DNS ou cliquer sur **Quitter** arrête Unbound,
retire les règles locales et **rétablit automatiquement les DNS précédents du
réseau**, sans boîte de dialogue intermédiaire. L’aide propose toujours un bouton
de secours **Rétablir les DNS du réseau** (avec autorisation administrateur) si
localhost reste configuré après un incident. La vérification de restauration
n’est plus bloquée par un résolveur loopback tiers préexistant (ex. `127.0.0.2`
ou `127.0.2.2`), tout en restant stricte sur `127.0.0.1`, `::1` et `127.0.0.53`.
Le mode DNS à l’ouverture reste inchangé pour la prochaine session. Voir
[Fiabilité](../../docs/FIABILITE.md).

### Port 53 bloqué, VPN, pare-feu et FAI

La récursion directe exige l’accès local et sortant au port DNS 53 (UDP/TCP).
KORBEN DNS refuse de démarrer et ne modifie pas les DNS du PC dans trois cas :

- **Port 53 déjà occupé** : un autre résolveur local (`dnsmasq`, AdGuard Home,
  etc.) écoute déjà sur le port 53 ; l’interface indique le programme détecté.
- **VPN ou pare-feu bloquant le port 53** : sous Windows, certaines protections
  VPN anti-fuite DNS / *Kill Switch* / *Threat Protection* installent des filtres
  noyau WFP (`BLOCK` sur le port 53, ex. NordVPN `NDivert` / `travis`) qui
  renvoient `os error 10013` même vers `127.0.0.1:53`. KORBEN DNS ne contourne
  jamais le pare-feu d’un VPN et affiche localement le filtre ou programme
  détecté. Sur les VPN qui le permettent, vous pouvez configurer `127.0.0.1` comme
  DNS personnalisé dans le VPN.
- **FAI ou réseau bloquant le port 53 sortant** (réseau d’entreprise, Wi-Fi
  public, certains opérateurs) : la résolution récursive directe est bloquée par
  le réseau lui-même et KORBEN DNS ne peut pas fonctionner sur Windows ou Linux
  dans cet environnement.

Linux avec `systemd-resolved` : la politique locale est écrite dans
`/etc/systemd/resolved.conf.d/90-korben-dns.conf` lors de l’activation puis
retirée automatiquement à la désactivation ou à la fermeture (avec rechargement
de `systemd-resolved`). Si `NetworkManager` tourne mais laisse les cartes
physiques `unmanaged` (Ubuntu 24.04 avec `netplan`/`systemd-networkd`),
l’auxiliaire utilise automatiquement `systemd-resolved`. En cas de secours
manuel, `dns-personnel restore-network` reste disponible avec droits administrateur.

## Blocages personnels — 0.8.2

Réglages → Filtres → Mes blocages accepte un domaine exact, `*.exemple.org`
pour les sous-domaines ou `||exemple.org^` pour les deux. Sans téléchargement,
avec refus des doublons, suppression à chaud et priorité à Toujours autoriser.
Les regex et jokers hors du préfixe `*.` sont refusés. Voir [FILTERING.md](FILTERING.md).
