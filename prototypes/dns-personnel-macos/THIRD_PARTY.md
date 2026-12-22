# Composants tiers macOS

Le code propre de cette distribution est proposé sous PolyForm
Noncommercial 1.0.0. Les composants tiers gardent leurs licences. Les droits
Apache-2.0 déjà accordés sur les copies antérieures restent valables.

- Unbound 1.26.3 et ldns 1.9.2 : NLnet Labs, BSD ; sources et signatures officielles, clé de publication `231018690C4D903EF419146AA144323DEAACDF45`.
- OpenSSL 3.5.9 LTS : Apache-2.0 ; bibliothèque privée statique ciblant macOS 26.
- libevent 2.1.13-stable : licences de son fichier LICENSE ; bibliothèque privée statique ciblant macOS 26.
- nghttp2 1.70.0 : licence MIT ; bibliothèque HTTP/2 privée statique pour le DoH natif d’Unbound.
- Dépendances Rust : versions et sommes de contrôle dans Cargo.lock ; inventaire et textes de licences copiés dans l’app.
- Frameworks macOS : dépendances système, non redistribuées par ce projet.

Le paquet contient `Contents/Resources/Licenses`, `provenance.json` pour les sources DNS, `native-dependencies.json` pour les bibliothèques privées et `rust-dependencies.json` pour Rust. Les archives C sont téléchargées depuis leurs projets officiels et épinglées par SHA-256. Les outils DNS sont liés statiquement à ces bibliothèques ; les frameworks macOS restent des dépendances système.

Une compilation locale utilise par défaut une signature ad hoc. Les distributions
officielles macOS 0.8.5 sont signées Developer ID et notarisées par Apple.
La signature et la notarisation ne remplacent pas un audit de sécurité.
