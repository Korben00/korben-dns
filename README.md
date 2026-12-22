<p align="center"><img src="docs/assets/mascot.svg" width="112" alt="Korben mascot"></p>
<h1 align="center">KORBEN DNS</h1>
<p align="center"><strong>Votre DNS. Votre ordinateur. Vos règles.</strong><br>Personal recursive DNS for macOS, Windows and Linux.</p>
<p align="center">Sources 0.8.36 · Source available · Noncommercial use</p>

KORBEN DNS donne à votre ordinateur son propre résolveur récursif. Unbound interroge
les autorités DNS directement, avec DNSSEC et une copie locale vérifiée de la
racine. L’app vit dans la barre de menus ou la zone de notification.

**[Télécharger les installateurs et vérifier leurs empreintes](https://dns.korben.info/versions/)** ·
[Guide illustré](https://dns.korben.info/guide/) · [English](#english) ·
[Construire](docs/BUILD.md) · [Architecture](docs/ARCHITECTURE.md) ·
[Fiabilité](docs/FIABILITE.md) · [Migration 0.8.19](docs/SECURITE-0.8.19.md) · [Licences](LICENSING.md)

<p align="center"><img src="docs/assets/app-fr.png" width="310" alt="Menu macOS : résolution locale active et DNS système sur KORBEN DNS"></p>

## Plateformes et fonctionnalités

| Plateforme | Interface | Installation |
|---|---|---|
| macOS 26+ · Apple Silicon | SwiftUI native | DMG |
| Windows · x64 | Tauri | Installeur EXE |
| Linux · x86-64 et ARM64 | Tauri | DEB et RPM |

- Résolution récursive locale sur `127.0.0.1` et `::1`, sans résolveur tiers par défaut.
- Sur macOS, secours DNS over TLS facultatif vers un fournisseur choisi ou un serveur personnel.
- Sur macOS, choix explicite d’utiliser ce serveur immédiatement lorsqu’un réseau perturbe seulement une partie des résolutions.
- Filtres DNS facultatifs, blocages personnels et exceptions prioritaires.
- Noms privés et partage sur le réseau local, désactivé par défaut.
- Reprise automatique après veille ou changement de réseau.
- Surveillance de la récursion réelle et récupération automatique avec tentatives espacées.
- Adaptation vérifiée des transports UDP/TCP vers les autorités, sans résolveur tiers.
- Français si le système est en français ; anglais dans les autres cas.

| Domaines privés | Filtres DNS |
|---|---|
| [![Noms locaux sur Mac](docs/assets/domains-fr.png)](docs/assets/domains-fr.png) | [![Blocages et listes sur Mac](docs/assets/filters-fr.png)](docs/assets/filters-fr.png) |

Captures macOS 0.8.36 avec des données d’exemple. Cliquez pour agrandir.

## Que se passe-t-il à l’arrêt ou en cas de panne ?

**Sur macOS, désactiver ou quitter restaure les DNS du réseau.** Quand le réseau
refuse les requêtes directes, l’app utilise le secours chiffré si vous l’avez
configuré ; sinon elle rend les DNS au réseau. Des délais d’attente confirmés
vers les autorités permettent aussi d’essayer ce secours choisi. Après son
échec, seul ce fournisseur est réessayé, avec des délais de 60, 120 puis
300 secondes, même si l’adresse locale reste identique. Le menu distingue la résolution
souveraine, déléguée et celle du réseau. En mode délégué, les filtres, les noms
privés et la validation DNSSEC restent locaux ; le fournisseur choisi reçoit
les requêtes publiques. En mode réseau, ces protections locales ne s’appliquent
plus aux requêtes système. Un arrêt du service par launchd et sa désinstallation
conservent localhost jusqu’à une intervention ou à la prochaine ouverture.

Sur **Windows et Linux**, la pause et « Quitter sans modifier les DNS » conservent
la configuration actuelle. Si elle pointe sur localhost, les noms peuvent ne plus
se résoudre. Le propriétaire de l’installation peut choisir **Rétablir les DNS du
réseau et quitter** ou lancer la restauration depuis l’aide, avec autorisation
administrateur. L’app vérifie les réglages avant de quitter ; cela ne prouve pas
que le réseau répond. Pas de secours chiffré automatique sur ces deux plateformes.
Les navigateurs et VPN peuvent imposer leur propre DNS sur tous les OS.

La récursion directe n’est pas universellement chiffrée. DNSSEC authentifie les
données ; il ne les rend pas invisibles. Le projet ne promet ni anonymat absolu,
ni disponibilité permanente, ni contournement de tous les blocages.

## Sources et validation

Pour travailler sur la version publiée, partez du tag et vérifiez les versions :

```sh
git clone --branch v0.8.36 --depth 1 https://github.com/Korben00/korben-dns.git
cd korben-dns
python3 prototypes/korben_dns_version.py --check
```

Suivez ensuite les [instructions de compilation](docs/BUILD.md) pour votre plateforme.
Les archives GitHub contiennent les sources, pas les installateurs signés.

Les sources macOS et les modules partagés sont dans
[`prototypes/dns-personnel-macos`](prototypes/dns-personnel-macos).
Le contrôleur Windows/Linux et l’interface Tauri sont dans
[`prototypes/korben-dns-desktop`](prototypes/korben-dns-desktop).
La version commune est définie dans `prototypes/korben-dns-version.json`.

[VALIDATION.md](prototypes/korben-dns-desktop/VALIDATION.md) présente les tests
effectués, leur périmètre et les limites de validation de chaque plateforme.
L’audit 0.5.1 et les essais des versions suivantes y sont distingués.
Les distributions macOS publiées sur le site sont signées Developer ID et notarisées par Apple.
L’installeur Windows reste non signé. La notarisation ne remplace pas un audit.

## Distribution et sécurité

Ce dépôt sert uniquement à publier les sources. Nous n’acceptons ni contributions externes, ni demandes de fonctionnalités, ni tickets de support.
Pour une faille de sécurité uniquement, [envoyez un signalement privé](https://github.com/Korben00/korben-dns/security/advisories/new). Voir la [politique de sécurité](SECURITY.md).

## Licence

Le code propre de cette distribution est proposé sous
**[PolyForm Noncommercial 1.0.0](LICENSE)** : modification et partage autorisés
pour les usages non commerciaux définis par cette licence. Les composants tiers
gardent leurs licences. Les droits Apache déjà accordés sur des copies antérieures
restent valables. Le nom, les logos et la mascotte ne constituent pas une autorisation
de présenter un fork comme officiel ; voir [TRADEMARKS.md](TRADEMARKS.md).

## English

[Downloads and checksums](https://dns.korben.info/en/releases/) · [Getting started](https://dns.korben.info/en/guide/) · [Security reports](SECURITY.md)

This repository distributes source code only. We do not accept contributions, feature requests or support tickets. Please report security vulnerabilities privately.

KORBEN DNS runs a personal recursive resolver on your device. It uses Unbound,
DNSSEC and a verified local root without a third-party recursive resolver by default.
It supports optional DNS filtering, priority exceptions and private names.
On macOS, an optional DNS-over-TLS fallback delegates public lookups to a provider
you select or a personal server while keeping filtering, private names and
DNSSEC validation local. Disabling or quitting restores the previous network DNS.
Confirmed authoritative timeouts also allow trying the selected fallback.
Failed fallbacks retry after 60, 120, then at most 300 seconds, even when the
local address remains unchanged. Only the selected provider is tried.
When direct DNS is refused and no encrypted fallback works, macOS returns to
the network DNS without the app's local protections. The menu shows which mode
is actually in use. Windows and Linux do not implement this automatic fallback.
Pausing or quitting without changing DNS leaves loopback configured if in use.
The installation owner can explicitly restore network DNS from Help or when
quitting, with administrator approval. The check confirms settings, not connectivity.

Original project code is source available under PolyForm Noncommercial 1.0.0.
Third-party licenses and previous Apache grants remain valid.
