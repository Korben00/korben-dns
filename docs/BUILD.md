# Construire KORBEN DNS

Python 3.11+, Rust stable compatible avec les lockfiles, Node.js/npm, outils C et
accès HTTPS aux sources officielles sont nécessaires. Les scripts construisent
des paquets sans les installer et ne doivent pas être lancés en administrateur.
Une installation ou un essai de service se fait dans une VM dédiée.

La passerelle HTTPS intégrée aux trois plateformes nécessite également Go.
Le script `prototypes/shared/relay-bridge/build.py` sélectionne `go1.27.3`
par défaut. Pour sélectionner une version corrigée plus récente, définissez
`KORBEN_RELAY_GOTOOLCHAIN` avant la compilation. Les sources de la dépendance
du relais sont incluses dans `vendor` ; aucun serveur officiel n’est requis.

## Version commune

Depuis la racine du dépôt :

```sh
python3 prototypes/korben_dns_version.py --check
```

Les deux projets doivent rester voisins : le contrôleur Windows/Linux réutilise
les modules Rust macOS par chemin relatif. Ne publiez pas seulement un des dossiers.

## macOS Apple Silicon

Outils Xcode, Swift, Cargo, Python, GnuPG et outils de compilation Unix requis.
Les bibliothèques privées sont compilées avec une cible macOS 26 ; elles ne sont
pas remplacées par les bibliothèques Homebrew du destinataire.

```sh
cd prototypes/dns-personnel-macos
cargo fetch --locked
python3 scripts/bootstrap.py
python3 scripts/build.py
python3 scripts/disk_image.py "dist/KORBEN DNS.app" "dist/KORBEN-DNS-0.8.22-macOS-arm64.dmg"
```

Le dernier script ouvre uniquement l’interface pour son contrôle graphique, sans
activer le DNS. `--skip-gui-smoke` permet de vérifier le paquet sans cette étape ;
il faut alors qualifier l’interface séparément. La signature par défaut est locale.
Une signature Developer ID et une notarisation nécessitent vos propres accès Apple,
qui ne doivent jamais être stockés dans le dépôt.

## Linux natif et Windows x64 depuis Linux

La construction Linux suit l’architecture de la machine. Pour produire les deux
architectures Linux, construire nativement sur ARM64 et sur x86-64. Depuis ARM64,
`cross_linux.py` et le conteneur décrits plus bas sont des outils complémentaires
pour x86-64.

Installer les prérequis de compilation Tauri : GTK3, WebKitGTK 4.1, libayatana
AppIndicator, outils de développement, pkg-config, patchelf, GnuPG, curl, Perl,
autoconf/automake/libtool. Le binaire distribué dépend de systemd et Polkit.
Pour Windows, ajouter MinGW-w64, le target Rust `x86_64-pc-windows-gnu` et les
prérequis de l’empaquetage NSIS. La destination utilise WebView2.

```sh
cd prototypes/korben-dns-desktop
python3 scripts/build.py --target linux --work ~/.cache/korben-dns/build-linux
# Dans une copie de travail distincte pour éviter de partager stage/engine :
python3 scripts/build.py --target windows --work ~/.cache/korben-dns/build-windows
```

Le dossier `--work` conserve les compilations intermédiaires d’une construction
à l’autre. Il doit appartenir à votre compte et n’être inscriptible ni par le
groupe ni par les autres ; les dossiers absents du chemin sont créés en mode
0700. Aucun élément du chemin ne peut être un lien symbolique : indiquez le
chemin réel. Chaque dossier parent doit appartenir à root ou à votre compte et
n’être inscriptible ni par le groupe ni par les autres, sauf s’il porte le
sticky bit, comme `/tmp`, et que l’élément suivant vous appartient.

Les scripts téléchargent les archives officielles. Les versions et empreintes
sont définies dans `prototypes/korben-dns-desktop/scripts/build_engine.py`, sauf
pour les archives signées d’Unbound, de ldns et de curl : elles sont épinglées
dans `prototypes/release_signatures.py`, module que partage le bootstrap macOS.
Chaque archive doit correspondre à son SHA-256 épinglé avant extraction ; une
archive signée doit en outre porter une signature détachée valide de la clé
attendue, désignée par son empreinte complète. Les notices sont conservées et
le manifeste du moteur contient les SHA-256 de sa charge utile.

### Linux x86-64 depuis ARM64

`prototypes/korben-dns-desktop/scripts/cross_linux.py` compile pour x86-64 sur
une machine Linux ARM64. Il utilise un sysroot Debian 12 amd64 préparé à part et
désigné par `--sysroot` : le script ne l’installe pas, mais rend relatifs, sur
place, ses liens symboliques absolus. Ce sysroot doit contenir
`etc/debian_version`, `usr/include` et `usr/lib/x86_64-linux-gnu`, et sa racine
doit être inaccessible au groupe et aux autres (mode 0700). `--sysroot` et
`--work` suivent les règles du dossier de travail ci-dessus ; seul `--work` est
créé s’il manque. Ils ne doivent ni se chevaucher, ni chevaucher le dossier
`prototypes/` des sources, ni être votre dossier personnel ou le contenir. La
CLI Tauri est installée dans `<work>/tauri` par `npm ci --ignore-scripts`,
depuis `package.json` et `package-lock.json` du projet.

```sh
cd prototypes/korben-dns-desktop
python3 scripts/cross_linux.py --sysroot ~/.cache/korben-dns/amd64-sysroot \
  --work ~/.cache/korben-dns/cross-linux
```

### Conteneur Linux x86-64

L’image `prototypes/korben-dns-desktop/packaging/Dockerfile.linux-amd64` ne
reprend aucun fichier du contexte de construction. Au lancement,
`prototypes/korben-dns-desktop/scripts/container_linux.py` recopie les sources
montées en lecture seule sur `/work`, installe la CLI Tauri dans `/opt/tauri`
par `npm ci --ignore-scripts` depuis le `package-lock.json` monté, puis
construit dans le dossier `/build` du conteneur. Les paquets `.deb` et `.rpm`
sont produits dans `/build/target/release/bundle`. Depuis la racine du dépôt :

```sh
docker build --platform linux/amd64 -t korben-dns-build:linux-amd64 - \
  < prototypes/korben-dns-desktop/packaging/Dockerfile.linux-amd64
docker run --name korben-dns-linux-amd64 --platform linux/amd64 \
  -v "$PWD:/work:ro" korben-dns-build:linux-amd64 python3 scripts/container_linux.py
docker cp korben-dns-linux-amd64:/build/target/release/bundle /chemin/des/paquets
docker rm korben-dns-linux-amd64
```

## Monter la version d’une source signée

Le build contrôle le SHA-256 épinglé avant la signature : il ne vérifie donc
jamais la signature d’une version d’Unbound, de ldns ou de curl qui n’est pas
encore épinglée. Avant de l’épingler :

1. Télécharger l’archive, sa signature `.asc` et la clé publique de publication.
   Pour NLnet Labs, la clé est le premier bloc `PGP PUBLIC KEY BLOCK` de
   `https://www.nlnetlabs.nl/signing-keys/`, celui que retient le build ; le
   second bloc de cette page est la clé du dépôt de paquets. Pour curl, la clé
   est `https://daniel.haxx.se/mykey.asc`.
2. Depuis la racine du dépôt, vérifier la signature dans un trousseau neuf avec
   `verify()` de `prototypes/release_signatures.py`, la fonction qu’appelle le
   build. Elle exige que gpg renvoie le code de sortie 0, qu’une ligne
   `[GNUPG:] VALIDSIG` nomme l’empreinte épinglée juste après `VALIDSIG` (clé
   signataire) et en fin de ligne (clé primaire), et qu’aucune ligne
   `[GNUPG:] REVKEYSIG` ni `[GNUPG:] KEYREVOKED` ne signale une clé révoquée.
   Une clé seulement expirée (`EXPKEYSIG`) reste acceptée. Pour curl, remplacer
   `r.NLNET_LABS_KEY` par `r.CURL_KEY`.

   Le bloc affiche d’abord la sortie de gpg, lignes `[GNUPG:]` comprises, pour
   le diagnostic seulement : une clé révoquée y apparaît en `REVKEYSIG` ou
   `KEYREVOKED`, une signature qui ne correspond pas à l’archive en `BADSIG`,
   une clé absente du trousseau en `NO_PUBKEY`, une autre clé par l’empreinte
   de la ligne `VALIDSIG`. Le verdict est celui de `verify()` et se lit sur la
   dernière ligne affichée : « Signature acceptée », ou « Signature refusée »
   après l’erreur `RuntimeError: Untrusted release signature`. Le code de retour
   du bloc suit ce verdict, 0 si la signature est acceptée et 1 sinon : dans un
   script sous `set -e`, un refus l’arrête. Le trousseau est supprimé dans les
   deux cas, avant cet arrêt :

   ```sh
   trousseau=$(mktemp -d)
   verdict=0
   {
     gpg --batch --homedir "$trousseau" --import cle.asc
     gpg --batch --homedir "$trousseau" --status-fd 1 \
       --verify archive.tar.gz.asc archive.tar.gz
     PYTHONPATH=prototypes python3 -c 'import sys, release_signatures as r; r.verify(
       ["gpg", "--batch", "--homedir", sys.argv[1]], sys.argv[2], sys.argv[3],
       r.NLNET_LABS_KEY)' "$trousseau" archive.tar.gz.asc archive.tar.gz
   } || verdict=$?
   gpgconf --homedir "$trousseau" --kill all; rm -r "$trousseau"
   if [ "$verdict" -eq 0 ]; then echo 'Signature acceptée'
   else echo 'Signature refusée' >&2; false; fi
   ```

3. Reporter ensuite la version et le SHA-256 de l’archive (`shasum -a 256` ou
   `sha256sum`) dans `prototypes/release_signatures.py`. Pour Unbound, revoir
   les correctifs sur la nouvelle version, puis reporter la version et les
   empreintes dans `prototypes/shared/unbound-patches/manifest.json` et dans le
   README de ce dossier. Chercher l’ancien numéro de version dans `prototypes/`
   pour mettre à jour ses autres mentions.
4. Relancer `python3 prototypes/test_release_signatures.py` et
   `python3 prototypes/test_unbound_patches.py`.

Changer une empreinte de clé épinglée ne relève pas d’une montée de version :
cela demande une revue distincte.

## Vérifier les modifications

```sh
(cd prototypes/shared/relay-bridge && go test -mod=vendor ./...)
cargo test --locked --manifest-path prototypes/dns-personnel-macos/Cargo.toml
cargo test --locked --manifest-path prototypes/korben-dns-desktop/Cargo.toml
python3 prototypes/test_release_signatures.py
python3 prototypes/test_private_dirs.py
cd prototypes/korben-dns-desktop && npm ci --ignore-scripts && npm test
```

Les bancs `tests/recovery_scenarios.py` et `tests/filter_policy_matrix.py` pilotent
le vrai moteur sur des ports isolés. Les tests nommés `*_vm`, `*_service` ou
`ui_lifecycle_*` modifient l’installation et le réseau : utiliser uniquement des
VM dédiées. Les rapports de validation indiquent précisément les limites des essais.

Le banc `prototypes/korben-dns-desktop/tests/runtime_reconnect.py` exerce le
contrôleur natif macOS et Unbound sur des ports isolés : contrôles retardés,
reprises successives, pause pendant une reprise et conservation des filtres.
Consultez `--help` pour fournir les exécutables et une copie racine vérifiée.
Il ne modifie pas les DNS du système ; les coupures d’interface et les essais du
service installé doivent rester dans une VM dédiée.
