# Composants tiers / Third-party components

La licence PolyForm Noncommercial 1.0.0 s’applique au code propre de KORBEN DNS.
Elle ne remplace pas les licences des composants tiers et ne leur ajoute pas de
restriction commerciale. Voir [LICENSING.md](LICENSING.md) pour le périmètre.

- **Unbound et ldns** : licences BSD de NLnet Labs, conservées dans
  [licenses/](licenses/). Les scripts de construction téléchargent leurs sources
  officielles et vérifient les signatures.
- **Bibliothèques C** : OpenSSL (Apache-2.0), libevent (licences de son fichier
  LICENSE), nghttp2 (MIT) et curl sur Windows (licence curl). Les versions,
  empreintes et notices sont gérées par les scripts de construction.
- **Dépendances Rust et Tauri** : versions verrouillées dans les Cargo.lock ;
  les notices amont sont collectées pendant la construction du paquet.
- **Outils npm** : versions verrouillées dans le package-lock.json du projet
  Windows/Linux ; leurs licences amont restent applicables.
- **Frameworks système** : fournis par l’OS, sous leurs propres conditions.

Inventaires et construction :

- [Composants macOS](prototypes/dns-personnel-macos/THIRD_PARTY.md)
- [Sources du moteur Windows/Linux](prototypes/korben-dns-desktop/scripts/build_engine.py)
- [Empreintes SHA-256 et contrôle des signatures d’Unbound, ldns et curl](prototypes/release_signatures.py)
- [Collecte des notices Rust Windows/Linux](prototypes/korben-dns-desktop/scripts/third_party.py)
- [Guide de construction](docs/BUILD.md)

Les notices complètes et inventaires générés sont inclus dans les applications
ou moteurs distribués. Les binaires et leurs dépendances compilées ne sont pas
inclus dans ce dépôt de sources. Conserver les textes, copyrights et exclusions
de garantie lors d’une redistribution.

The original KORBEN DNS code uses PolyForm Noncommercial 1.0.0. Third-party code
retains its upstream licenses. This index does not replace those licenses or
revoke rights already granted on earlier Apache-2.0 copies.
