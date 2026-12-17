# Fiabilité de KORBEN DNS

État des sources 0.8.29 au 17 décembre 2026, hors distribution. L’objectif est de
distinguer une panne du moteur, un chemin réseau indisponible et une mesure
manquante. Une réponse sur un domaine ne garantit ni la résolution de tous les
noms, ni le chemin suivi par un navigateur ou un VPN qui impose son DNS.

## Changements réalisés

- Les deux accueils séparent moteur local, DNS système et filtres. Un bilan de
  santé absent, futur, vieux de plus de 150 secondes ou non concluant ne suffit
  plus à annoncer que la résolution est prête.
- Le test local et le contrôle du chemin système se déroulent en parallèle.
  L’attente du contrôle système est limitée à huit secondes. L’appel natif peut
  continuer après ce délai ; un seul de ces appels est autorisé à la fois. Une
  absence de résultat n’est pas assimilée à une panne DNS.
- Les interfaces bloquent les modifications des préférences du service quand
  la lecture n’est pas fiable. Sur le bureau Tauri, les lectures périodiques ne
  s’empilent plus, une réponse tardive ne remplace pas une commande plus récente
  et un service lent ne suffit plus à déclencher une réinstallation.
- Les deux contrôleurs peuvent reprogrammer la mise à jour de la racine DNS
  après un échec de démarrage ou un arrêt anormal récupérable du traitement.
  Cela ne débloque pas un traitement qui ne se termine jamais.

### Lectures du contrôleur Windows/Linux

L’inspection des interfaces ne bloque plus `snapshot()`. Un seul travailleur par
inspecteur alimente le contrôleur et la surveillance LAN, sans file d’attente.
Renouvellement au plus tôt après 5 s, expiration à 15 s. Une invalidation écarte
aussi le résultat en vol. L’interface dispose d’un inspecteur de secours si le
service est indisponible. Une lecture manquante ne vaut ni « réseau vide » ni
« DNS restaurés ». Sans bilan LAN au lancement, le moteur démarre sur la boucle
locale ; les adresses de partage ne sont annoncées qu’après prise en compte par
le moteur. Les changements de partage peuvent nécessiter un redémarrage du moteur.

Les écritures réseau et le pare-feu restent sérialisés sur le contrôleur, avec un
délai de 20 s **par appel** de l’auxiliaire. La connexion au service, le lancement,
l’autorisation administrateur et l’arrêt peuvent donc toujours prendre du temps.

### Sortie et reprise Windows/Linux

- **Désactivation et sortie (`Quitter`)** : le service arrête Unbound, retire les
  règles de partage local (et les filtres WFP sous Windows) et **rétablit
  automatiquement les DNS précédents du réseau**, sans boîte de choix supplémentaire.
  Fermer la fenêtre masque l’app dans la zone de notification.
- **Rétablir les DNS du réseau (secours)** : reste disponible dans *Aide et à propos*
  (et sur l’accueil uniquement si le service est indisponible alors que localhost
  est encore configuré). L’opération requiert l’autorisation administrateur.
- **Refus de démarrage si le port 53 est indisponible** : avant de modifier les DNS
  du système, le contrôleur vérifie que le port 53 local est libre, qu’aucun filtre
  local (`10013`) ou proxy DNS tiers (`127.0.0.2`, `127.0.2.2`, etc.) ne bloque
  l’accès, et que les autorités DNS répondent sur le port 53. Sur Windows, le
  contrôleur interroge la table WFP en lecture seule (`FwpmFilterEnum0` /
  `FwpmProviderGetByKey0`) pour identifier localement un filtre noyau tiers
  bloquant le port 53 (en donnant priorité aux filtres `BLOCK` explicites sur le
  port 53 / DNS avant les filtres `ALE_AUTH_CONNECT` plus larges). En cas de
  blocage, le démarrage est refusé sans modifier les DNS du PC et l’interface
  explique la cause (FAI/réseau ou programme tiers identifié localement, jamais
  exporté dans le fichier de diagnostic). KORBEN DNS ne contourne et ne supprime
  jamais les règles pare-feu ou WFP d’un logiciel tiers.
- Windows et NetworkManager conservent les DNS modifiés depuis la prise en charge.
  La restauration relit les écritures. NetworkManager conserve la réapplication
  à terminer et vérifie l’UUID du profil actif. Sur Linux, lorsque NetworkManager
  est actif mais laisse les interfaces physiques en état `unmanaged` (cas fréquent
  sur Ubuntu 24.04 avec `netplan`/`systemd-networkd`), l’auxiliaire bascule
  automatiquement vers `systemd-resolved`. `systemd-resolved` vérifie les
  valeurs par lien et ne retire que la politique dont le contenu est reconnu.
  En cas d’échec de ces écritures, la sauvegarde reste disponible pour réessayer.
- L’interface vérifie ensuite la route par une nouvelle lecture, **sans le cache**.
  Pas de confirmation sur une lecture absente, une liste vide ou la persistance de
  `127.0.0.1` / `::1` (`127.0.0.53` sous Linux). Un autre résolveur loopback tiers
  préexistant (`127.0.0.2`, `127.0.2.2` Cloudflare WARP) ne bloque plus la validation
  de la restauration.

### Confidentialité des exports

Les deux interfaces exportent `korben-dns-summary-v1` : indicateurs d’état et de
route, décomptes, événements ou compteurs disponibles et sondes fixes. L’export
ne recopie ni préférences, ni activité, ni adresses des DNS configurés, ni noms
d’interfaces, ni messages libres du contrôleur. Les cibles des sondes, les heures,
le PID et la génération du moteur peuvent rester visibles. Le rapport n’est pas
anonyme. Il est enregistré localement, pas transmis automatiquement.

Sous Windows et Linux, `startup_diagnostics` distingue l’erreur de communication
actuelle (`service_error`) du dernier échec moteur observé par l’application
(`last_engine_failure`, code fermé et heure du statut). Ce dernier reste en mémoire
pendant une nouvelle tentative, une indisponibilité du service, une pause ou un arrêt
du moteur. Il disparaît au démarrage réussi, au retrait du service, au changement de
propriétaire ou à la fermeture de l’application. `last_restore_check` décrit le dernier
contrôle après restauration, sans adresse. Sous Windows, `local_default: false` peut
coexister avec `loopback_server` si la liste mélange DNS distants et locaux. `local_port_53_in_use`
signale un conflit local constaté. `authority_network.authority_access_denied_10013`
compte uniquement les sondes directes refusées par Windows, pas les délais dépassés
ni les sondes locales. Ce constat ne désigne ni un logiciel ni la cause du démarrage raté.

Sous Windows, `engine_local_service` indique si le processus du moteur appartient
à LocalService et `wfp_rules_verified` si les règles KORBEN DNS ont pu être vérifiées
avant l’arrêt du moteur. Ces contrôles ne permettent pas d’attribuer un refus à un filtre.
Un refus TCP local pendant la connexion au moteur en écoute est signalé séparément
d’un dépassement du délai de réponse du contrôleur (`control_timeout`).

`last_engine_failure.trace` décrit la dernière tentative de vérification avant arrêt :
commande de contrôle, présence et série de la zone, réponse SOA (RCODE, AD, série).
`local_canary` vérifie uniquement la réponse locale fixe de `health.dns-personnel.test`
en UDP et `local_canary_tcp` en TCP, sans récursion ni DNSSEC, avant l’arrêt du moteur
encore vivant. `root_io`, `udp_io` et `tcp_io` situent les erreurs d’échange. Sous Windows,
`udp_listener` et `tcp_listener` comparent les sockets IPv4 locales ou génériques au PID
du moteur sans exporter ce PID. `udp_query_delta` et `tcp_query_delta` mesurent les variations
du compteur global d’Unbound pendant chaque sonde (trafic concurrent possible). Une réponse
correcte ne valide pas la racine. `unbound_error` est une catégorie issue de stderr,
jamais la ligne brute. Une valeur nulle indique une observation non disponible.

Sur macOS l’aperçu permet de relire le fichier. Le dernier test conserve ses dates,
son code de réponse et son contexte de validité, sans le nom saisi ni le libellé
du fournisseur. La CLI `diagnose` sans `--summary` reste détaillée, notamment
pour les journaux et la configuration réseau : ne pas la confondre avec l’export.

## Mesures reproductibles

Sur le Mac de développement, compilation Rust de test, depuis
`prototypes/korben-dns-desktop` :

```sh
cargo test --locked --offline -p korben-dns-core --lib snapshots_do_not_wait -- --nocapture
KORBEN_DNS_INSPECTION_TIMEOUT_TEST=1 cargo test --locked --offline -p korben-dns-core --test slow_inspection -- --nocapture
```

| Essai du 12 décembre 2026 | Échantillons | p95 | p99 |
|---|---:|---:|---:|
| Appels directs de `snapshot()` avec une inspection suspendue par le test | 500 | 24,9 µs | 30,4 µs |
| Requêtes `Inspect` via IPC local pendant le délai de 20 s et la reprise | 227 | 92,2 ms | 94,0 ms |

Le second essai utilise le contrôleur de bureau réel en mode non privilégié,
dans un dossier temporaire, avec un auxiliaire Python simulé. Le premier appel
expire ; la lecture suivante rétablit le bilan sans redémarrage du contrôleur.
La commande `Stop` a répondu en 89,7 ms **moteur déjà en pause**. La suite ordinaire
libère le premier appel après 40 lectures au lieu d’attendre son expiration.
Ces chiffres ne mesurent ni le débit DNS, ni l’arrêt d’un moteur actif, ni la
latence de bout en bout de l’interface, ni un gain par rapport à une autre version.

## Prochaines validations

### P0 — Qualifier les pannes sur les systèmes cibles

- En VM dédiée pour chaque OS, tester installation, mise à niveau, veille,
  changement de réseau, VPN, réseau IPv6 seul, refus DNS partiel, horloge
  décalée, arrêt brutal du moteur et restauration interrompue. Comparer les
  DNS avant/après et les réponses réelles à l’état présenté par l’interface.
- Pour chaque panne : vérifier que les tentatives restent espacées, que la
  reprise est détectée et qu’aucun secours non choisi n’est utilisé. Répéter
  avec les filtres et le partage LAN activés puis désactivés.
- Mesurer séparément les lectures et la pause moteur actif pendant les écritures
  réseau lentes, interface affichée puis masquée. Si le contrôleur reste bloqué,
  déplacer les écritures dans une file sérialisée avec annulation avant exécution,
  vérification de l’intention et relecture après chaque opération.

### P1 — Mesurer et durcir chaque distribution

Associer à chaque paquet sa version, son empreinte et le résultat des contrôles
de signature et d’installation. Comparer à la version précédente, à charge
identique, le débit, les latences à cache froid et chaud, la mémoire et le temps
de reprise. Séparer les réponses DNS valides sans adresse des expirations de
délai. Conserver des agrégats locaux, sans historique des domaines consultés.
Sur Windows, prioriser la signature de l’installeur et la séparation des droits
du moteur et des opérations administrateur avant diffusion élargie.

## Vérifications de cette itération

- Rust sur macOS : 203 tests réussis côté Mac, 137 unitaires et un test IPC côté
  bureau ; le pilote de laboratoire `upstream_transport_driver` est ignoré dans
  chaque suite. JavaScript : 27 tests réussis. Auxiliaires simulés : 24 tests
  Python et 10 assertions PowerShell, dont des restaurations interrompues.
- Swift : 57 tests avec réponses injectées ; 54 rendus de l’accueil et des
  réglages en français et anglais. Configuration DNS du Mac inchangée.
- Interface Tauri simulée dans Chrome et WebKit de 320 à 400 px, en clair et
  sombre : navigation, pause/reprise, test, filtres, partage, panne et retour,
  annulation de sortie et restauration seule. Pas de demande d’élévation réelle.
- Compilation de contrôle Tauri sur le Mac sans embarquer les ressources de
  `stage/engine`, absentes localement. Pas de validation des installateurs,
  des services privilégiés en VM ni de mesure de disponibilité en production.

Voir aussi [la construction](BUILD.md) et [les pannes partielles](PARTIAL-NETWORK-FAILURES.md).
