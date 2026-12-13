# Fiabilité de KORBEN DNS

État des sources 0.8.18 au 12 décembre 2026, hors distribution. L’objectif est de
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

- **Pause, fermeture forcée, retrait du service ou sortie sans modification** :
  pas de retour automatique aux anciens DNS. Si localhost reste configuré sans
  moteur, les résolutions système peuvent échouer. Fermer la fenêtre masque l’app.
- **Rétablir les DNS du réseau** : choix explicite depuis l’aide, l’accueil en
  pause ou la boîte de sortie. L’opération requiert l’autorisation administrateur.
  Elle attend la libération du verrou du contrôleur et enregistre la pause avant
  d’appliquer la sauvegarde. Les requêtes confiées au réseau perdent les
  protections de KORBEN DNS. Le réglage du prochain lancement ne change pas.
- Windows et NetworkManager conservent les DNS modifiés depuis la prise en charge.
  La restauration relit les écritures. NetworkManager conserve la réapplication
  à terminer et vérifie l’UUID du profil actif. `systemd-resolved` vérifie les
  valeurs par lien et ne retire que la politique dont le contenu est reconnu.
  En cas d’échec de ces écritures, la sauvegarde reste disponible pour réessayer.
- L’interface vérifie ensuite la route par une nouvelle lecture, **sans le cache**.
  Pas de fermeture automatique sur une lecture absente, une liste vide, un mélange
  avec localhost ou un autre résolveur de boucle locale. À ce stade les réglages
  peuvent déjà être restaurés et la sauvegarde consommée. Un VPN, un bail DHCP
  tardif ou une politique globale `systemd-resolved` encore chargée peuvent demander
  une vérification manuelle. Aucune relance forcée du gestionnaire réseau. Une
  configuration confirmée ne prouve pas qu’un serveur répond effectivement.

### Confidentialité des exports

Les deux interfaces exportent `korben-dns-summary-v1` : indicateurs d’état et de
route, décomptes, événements ou compteurs disponibles et sondes fixes. L’export
ne recopie ni préférences, ni activité, ni adresses des DNS configurés, ni noms
d’interfaces, ni messages libres du contrôleur. Les cibles des sondes, les heures,
le PID et la génération du moteur peuvent rester visibles. Le rapport n’est pas
anonyme. Il est enregistré localement, pas transmis automatiquement.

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
