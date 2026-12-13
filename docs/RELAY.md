# Transport HTTPS de KORBEN DNS

Le mode relais garde l’itérateur, DNSSEC, le cache, les filtres et les
zones privées dans Unbound. Il transporte les sous-requêtes autoritatives
en HTTPS, des racines aux serveurs de domaine. Une erreur du relais ne
déclenche ni port 53 direct, ni passage à un résolveur tiers par l’app.
L’option Direct restaure le comportement ordinaire et les réglages de
secours enregistrés. La sélection du chemin n’oblige pas les autres
applications ou les VPN à utiliser le DNS système.

Dans Réglages → Général, choisissez le relais personnalisé, puis indiquez
son URL HTTPS de base, par exemple `https://relay.example:443`. Pour une
URL avec un nom, fournissez aussi une IP d’amorçage : elle évite un lookup
du relais alors que le DNS est indisponible. Le nom de l’URL reste celui
du certificat, dont la chaîne doit être approuvée par le système.

Le binaire Go embarqué n’écoute que sur 127.0.0.1, sur un port éphémère.
Son canal avec Unbound utilise AES-256-GCM, des clés par direction et des
nonces frais. Le nonce de la requête est vérifié dans la réponse. La
clé de session disparaît avec les deux processus. Le bridge ne survit
pas à la fermeture de son canal de vie par le contrôleur. Le code
client HTTPS est fourni hors ligne, depuis le commit
`8647b35b6bfac0f2e3f2922ca099ef1e1aab56de` du
[dépôt du relais](https://github.com/Korben00/korben-dns-relay).

## Relais privé

Un administrateur peut fournir au service un fichier
`relay-access.json` dans son dossier d’état protégé (propriétaire du
service, mode 0600 sur Unix ou ACL équivalente sous Windows). Ce fichier
ne fait pas partie de la configuration exportée. Champs : `url`,
`bootstrap_ip` (IP, ou null si URL numérique) et `token` (jeton
hexadécimal de 64 caractères généré par le relais). Le jeton n’est
envoyé que si l’URL et l’IP correspondent exactement. Redémarrer la
résolution pour appliquer un nouveau jeton. Les réglages graphiques ne
saisissent ni n’affichent ce fichier.

## Instance officielle

`https://relaydns.korben.info` est réservé dans l’interface. L’option
reste indisponible tant que la construction n’intègre pas une IP
d’amorçage qualifiée via `KORBEN_DNS_OFFICIAL_RELAY_IP`. Ne pas activer
cette option avec une adresse fictive ou un jeton partagé embarqué.
Pour fournir la récursion générale à des clients distincts, prévoir
une attribution de jetons révocables avec quotas. Le mode anonyme du
relais actuel ne permet qu’une liste fermée d’IP.

La terminaison HTTPS est possible sur un VPS, avec un compte de service
sans privilèges, une chaîne TLS complète pour le sous-domaine et une
sortie UDP/TCP 53 filtrée. Réserver les modifications DNS au moment où
l’instance réelle est vérifiée. Un
[Worker Cloudflare](https://developers.cloudflare.com/workers/runtime-apis/tcp-sockets/#considerations)
ne couvre pas le transport UDP ni toutes les IP nécessaires ; un tunnel
peut relier un serveur existant, sans le remplacer. Un hébergement
mutualisé ne permet généralement pas d’installer un service réseau de
type serveur. Une offre administrable doit être vérifiée séparément.

## Construction et qualification

La construction exige Go 1.27.3 ou une version corrigée plus récente,
en plus des outils habituels. Les scripts embarquent le bridge et ses
notices dans le paquet, avec le moteur Unbound identifié par empreinte.

Le [harnais Linux](../prototypes/korben-dns-desktop/tests/relay_e2e.py)
isole le client et les autorités dans des espaces réseau distincts. Il
vérifie une hiérarchie DNSSEC racine → TLD → zone, cache vide, sortie
client HTTPS seule, réponses invalides, troncature UDP suivie de TCP,
cache chaud, noms privés et coupure du relais. Les deux sondes de
contrôle sur le port 53 doivent être bloquées ; aucune autre tentative
ne doit augmenter le compteur pendant les requêtes d’Unbound.

Le [harnais macOS](../prototypes/korben-dns-desktop/tests/relay_e2e_macos.py)
isole les sorties d’Unbound et du bridge au niveau du processus. Un relais
de test sur la boucle locale contacte des autorités réelles. L’essai
vérifie le refus effectif de deux connexions de contrôle (UDP et TCP 53),
deux résolutions à froid validées par DNSSEC, les noms privés et la
panne du relais. La CA de test n’est pas installée sur la machine.

Le [harnais Windows](../prototypes/korben-dns-desktop/tests/relay_e2e_windows.py)
est réservé à une VM jetable. Après un contrôle DNSSEC direct positif,
il isole la VM d’Internet, vérifie les refus UDP/TCP 53 et rejoue le
transport avec Unbound et la passerelle x64 via une autorité HTTPS
simulée. Il vérifie le repli TCP, la résistance aux réponses locales
forgées et la restauration des routes de la VM. Ce test ne prétend pas
qualifier DNSSEC vers les autorités publiques via relais sous Windows.

Ces essais décrivent la qualification du transport, pas la disponibilité
d’un service officiel. Le relais personnalisé et le relais officiel sont
deux options distinctes.
