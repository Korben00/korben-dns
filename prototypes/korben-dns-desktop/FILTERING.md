# Filtrage DNS — KORBEN DNS

La fonction est facultative, désactivée par défaut et sans liste préinstallée.
Le même module Rust produit les politiques RPZ d’Unbound pour macOS, Windows
et Linux. Les clients DNS UDP/TCP, DoH local et du partage LAN utilisent cette
même politique. Aucun résolveur récursif tiers n’est ajouté.

Depuis la 0.8.16, les quatre politiques RPZ sont réservées aux requêtes des
clients autorisés. Elles ne s’appliquent plus aux recherches internes des
adresses des serveurs faisant autorité ou des données de validation DNSSEC.
Bloquer un nom de serveur DNS reste donc effectif lorsqu’un client le demande,
sans empêcher Unbound de résoudre d’autres domaines qui dépendent de ce serveur.
Les alias CNAME restent filtrés pour tous les types, notamment A, AAAA, TXT et
HTTPS. Un correctif local d’Unbound 1.26.2 conserve les informations client
nécessaires à ces contrôles ; il est appliqué après vérification de la signature
amont et identifié dans les sources et la provenance du moteur.

## Utilisation

1. Ouvrir Réglages → Filtres et activer le filtrage.
2. Saisir un domaine dans Mes blocages, ou choisir Ajouter AdGuard DNS / Ajouter une liste avec son URL HTTPS directe.
   Pour HaGeZi, choisir le format Adblock et conserver le `@latest` dans le chemin.
   Exemple pour Light : `https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/light.txt`.
3. Consulter le nombre de règles chargées, les règles incompatibles et la date
   de mise à jour. Un échec de téléchargement conserve la dernière copie valide. Un cache endommagé ou une limite totale dépassée sont signalés sans prétendre que la source est appliquée.
4. En cas de faux positif, saisir le nom dans Vérifier un domaine puis choisir
   Débloquer. Toujours autoriser permet aussi de saisir directement une exception.
   Avec l’activité temporaire activée, une réponse bloquée indique sa liste et
   propose le même déblocage.

Une exception personnelle inclut le domaine et ses sous-domaines, et passe avant
tous les blocages, y compris personnels. Les domaines privés créés dans l’app et la sonde système
`dns-personnel.test` restent accessibles. Supprimer une exception réapplique les
listes ; désactiver une liste ou le filtrage conserve le service DNS en marche.
Les changements sont appliqués sans redémarrer le contrôleur. Un changement effectif de politique invalide le cache récursif et annule les requêtes en cours qui utilisaient les anciennes décisions, afin de couvrir aussi les alias CNAME. Une mise à jour identique ou un simple changement de libellé conserve le cache. Un navigateur peut conserver brièvement son ancienne réponse négative.

Vérifier un domaine consulte la politique chargée sans envoyer de requête DNS.
Ce diagnostic ne prouve pas le routage d’un navigateur : utiliser aussi Tester
la connexion et, si nécessaire, l’activité temporaire. Lorsque le moteur est
en pause, la vérification compile les préférences actuelles sans démarrer le moteur. Elle porte sur le nom saisi ; la résolution réelle peut aussi rencontrer un alias CNAME filtré.

## Mes blocages

Aucune liste ni téléchargement nécessaire. Ajouter une règle active les filtres.
Chaque règle est visible, peut être supprimée et les doublons normalisés sont
refusés dans le formulaire. Les préférences antérieures migrent avec une liste
personnelle vide. Le filtrage et les règles restent conservés lorsqu’on les met
en pause.

| Saisie personnelle | Portée |
|---|---|
| `exemple.org` ou `|exemple.org|` | Ce nom exact, sans ses sous-domaines |
| `*.exemple.org` | Tous ses sous-domaines, sans le domaine parent |
| `||exemple.org^` | Le domaine et tous ses sous-domaines, syntaxe DNS Adblock |

Pour les règles correspondant au même nom, priorité : Toujours autoriser et noms privés protégés, puis Mes blocages, puis
les listes téléchargées. Une exception contenue dans une liste ne neutralise
pas un blocage personnel explicite. Vérifier un domaine identifie Mes blocages ;
Débloquer crée une exception personnelle prioritaire, incluant les sous-domaines.
La suppression de cette exception rétablit le blocage. L’activité indique
KORBEN DNS comme source d’un blocage personnel.

Une exception sur le nom demandé autorise aussi sa chaîne d’alias CNAME,
conformément à la sémantique RPZ. Une cible portant un autre nom bloqué reste
bloquée lorsqu’elle est demandée directement. Autoriser une cible ne débloque
pas un alias explicitement bloqué ; les noms comparés sont distincts.

Seul le joker DNS initial `*.` est accepté. Les autres positions de `*`, les
regex, les URL, les chemins et les modificateurs `$…` sont refusés explicitement,
sans élargir leur sens. Pour autoriser un nom, utiliser Toujours autoriser plutôt
que `@@` dans ce formulaire. Les noms internationalisés utilisent le punycode.
Au plus 512 règles personnelles, sous réserve de la limite globale de 64 Kio
des préférences. Elles comptent dans le budget de 500 000 règles actives.

Les politiques sont quatre zones RPZ ordonnées : exceptions personnelles et noms protégés, blocages personnels, exceptions de listes, blocages de listes. Les exceptions exactes restent séparées des blocages par sous-domaines pour ne pas créer de déblocage implicite des descendants. Les règles redondantes sous un joker parent sont retirées
de la zone générée afin d’éviter les trous de correspondance DNS causés par un
nom plus précis. Aucune expression fournie par l’utilisateur n’est exécutée.

## Formats acceptés dans les listes téléchargées

| Entrée | Effet |
|---|---|
| `||ads.example.org^` | Bloque le domaine et ses sous-domaines |
| `@@||ok.ads.example.org^` | Autorise le domaine et ses sous-domaines |
| `|ads.example.org|` | Bloque uniquement ce nom exact |
| `@@|ok.ads.example.org|` | Exception pour ce nom exact |
| `ads.example.org` | Bloque uniquement ce nom exact |
| `0.0.0.0 ads.example.org` | Entrée hosts de blocage, nom exact |
| `127.0.0.1 ads.example.org`, `:: ads.example.org`, `::1 ads.example.org` | Même traitement hosts |

Une règle de blocage produit NXDOMAIN pour les types de requête concernés par
ce nom. Les exceptions de liste passent avant les règles de blocage, quelle que
soit l’ordre des sources. Les noms sont normalisés en minuscules ; pour un nom
internationalisé, utiliser sa forme ASCII/punycode.

Dans les listes téléchargées, les modificateurs (`$important`, `$dnsrewrite`, `$third-party`, etc.), expressions
régulières, motifs génériques, chemins d’URL et filtres cosmétiques sont ignorés
et comptés. Ils ne sont jamais approximés en règles plus larges. Une liste sans
aucune règle DNS prise en charge est refusée. Les commentaires et en-têtes sont
ignorés. Cela couvre un sous-ensemble DNS du format Adblock/AdGuard, et non toutes
les possibilités de l’extension de navigateur. Une pub servie par le même domaine
que le contenu ne peut pas être séparée par ce filtrage DNS.

Le raccourci AdGuard utilise la liste officielle dédiée au DNS :
<https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt>.
Références : [syntaxe DNS AdGuard](https://adguard-dns.io/kb/general/dns-filtering-syntax/),
[RPZ Unbound](https://unbound.docs.nlnetlabs.nl/en/latest/topics/filtering/rpz.html).

## Téléchargements et données

- Au plus 8 sources, 512 blocages personnels, 512 exceptions et 500 000 règles actives au total ; chaque
  réponse téléchargée est limitée à 8 Mio. Une source supplémentaire dépassant
  le budget total est écartée entièrement et signalée, sans arrêter le DNS.
- URL HTTPS directe sur 443, sans identifiants, redirection ou proxy. Les noms
  locaux et littéraux IP sont refusés. Les adresses résolues doivent toutes être
  publiques, puis l’adresse de connexion est épinglée pour éviter le rebinding.
  La vérification TLS reste active. Les noms de liste ne deviennent jamais des
  directives Unbound ni des arguments de shell.
- Mises à jour à 24 heures, contrôlées périodiquement ; un échec peut être retenté
  au contrôle horaire suivant. Actualiser les listes déclenche une nouvelle
  tentative. Les téléchargements se font hors de la boucle du contrôleur, avec
  des délais bornés ; un travailleur en échec libère l’indicateur de progression.
- Cache de listes local, écrit atomiquement et revalidé avant compilation. Les
  listes et exceptions sont conservées sur disque ; elles ne contiennent pas
  l’historique des requêtes. Les éditeurs voient la connexion de téléchargement,
  sans recevoir les noms demandés au DNS. Les sources choisies constituent une
  politique de confiance : une mauvaise liste peut bloquer des sites utiles.
- Les requêtes ne sont pas enregistrées sur disque par cette fonction. L’activité
  facultative reste limitée à 200 réponses en RAM et cinq minutes.

Les règles sont des données non fiables : validation ASCII des noms, refus des
suffixes spéciaux RPZ, limites des fichiers, schémas fermés, connexion publique
épinglée et paramètres fixes séparent leur contenu des commandes privilégiées.
Une erreur de mise à jour garde le dernier filtrage valide ; ce choix privilégie
la continuité mais n’assure pas la fraîcheur de la liste pendant une panne.

## Audit et validation

Les correctifs de l’audit **0.5.1** sont conservés. Les évolutions de filtrage et de blocages personnels jusqu’à **0.8.2**
n’ont pas été couvertes par cet audit indépendant. Les tests de cette livraison sont
documentés séparément dans [VALIDATION.md](VALIDATION.md), avec les environnements
réellement exécutés et les réserves. Aucun test ne garantit l’absence de faille.
