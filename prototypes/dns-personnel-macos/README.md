# KORBEN DNS — macOS 0.8.31

La 0.8.31 (build 49) aligne la version macOS avec la sortie multi-OS Windows et
Linux (fenêtre masquée au lancement à la connexion sur Windows et Linux, avec un
réglage pour l’afficher, et corrections d’affichage sous Wayland).

La 0.8.30 (build 48) aligne la version macOS avec la sortie multi-OS Windows et
Linux (coexistence Windows ICS / WSL2 / Docker, dépendances RPM portables
openSUSE / Fedora et détection des conflits DNS WireGuard sous Linux).

La 0.8.29 (build 47) aligne la version macOS avec la sortie multi-OS Windows et
Linux, masque dans l’interface les réglages de relais HTTPS tant qu’aucun relais
officiel n’est déployé, et précise dans les guides FR/EN les limites liées au
port DNS 53 (autre logiciel DNS, VPN, pare-feu ou réseau bloquant le port 53).
La localisation complète français/anglais est vérifiée sur l’ensemble des vues.

La 0.8.12 (build 34) ajoute un secours DNS over TLS facultatif lorsque le réseau
refuse la résolution directe. Le menu distingue la résolution souveraine,
déléguée à un fournisseur choisi et celle du réseau, uniquement quand le chemin
utilisé par macOS le confirme. Les filtres, noms privés et contrôles DNSSEC
restent locaux en mode délégué ; ils ne protègent plus les requêtes système
lorsque les DNS du réseau sont rétablis. Le secours est désactivé par défaut.

Désactiver, quitter, ouvrir en pause ou fermer de force l’interface restaure les
DNS enregistrés avant l’activation. La prise en charge de localhost attend une
première réponse locale du moteur. La vérification des grosses listes de
filtrage est allégée sans retirer les règles chargées par Unbound. Le numéro
9034 désignait un paquet de test ad hoc et n’est pas réutilisé.

La 0.8.11 (build 33) distingue un moteur local défaillant d’un accès aux
autorités DNS refusé ou indisponible. Lorsque des mesures directes confirment
l’absence de chemin exploitable, le moteur local reste actif avec son cache et
ses noms privés. Le contrôleur vérifie le retour du réseau toutes les quinze secondes sans
enchaîner des redémarrages inutiles. L’interface indique le refus ou
l’inaccessibilité observés, sans les attribuer à un opérateur ou un VPN précis.
Une mesure incomplète déclenche une nouvelle mesure ; le délai de protection
d’un véritable essai de transport ne doit pas être appliqué à un simple contrôle.

La récursion directe nécessite un accès aux autorités sur UDP ou TCP 53.
Si les deux transports sont bloqués, l’app ne peut pas rétablir cet accès en
changeant simplement de transport. Par défaut, aucun DNS tiers de secours n’est ajouté ; un secours chiffré est disponible en option (voir plus bas).

La 0.8.10 (build 32) ajoute une adaptation du transport vers les autorités DNS.
Lorsqu’une panne générale est confirmée, le contrôleur compare de vraies réponses
DNS UDP/TCP sur IPv4 et IPv6. Il essaie TCP uniquement si plusieurs autorités
répondent ainsi alors qu’UDP échoue, puis exige deux résolutions extérieures
validées par DNSSEC pour conserver ce choix. L’essai se fait en place, avec retour
au mode précédent s’il échoue. Les réponses positives en cache, les filtres,
les noms privés et les clients UDP locaux sont conservés. Un changement réel
de route réévalue le choix ; une simple notification de réveil ne suffit pas.
Si TCP cesse ensuite de fonctionner sans changement d’adresse, le même contrôle
peut confirmer un retour vers UDP. Chaque direction possède sa propre limite
de fréquence ; un premier retour utile n’attend pas le délai de l’autre sens.

L’interface distingue désormais un moteur local démarré d’une résolution
extérieure confirmée. Le diagnostic ajoute des sondes d’autorités fixes, leurs
familles IP, transports, réponses et délais. Ces observations directes ne sont
pas présentées comme une validation DNSSEC. Aucun historique de navigation
n’est ajouté. Si le réseau rend UDP et TCP 53 inaccessibles, la récursion directe
reste indisponible : aucun DNS tiers ni contournement de DNSSEC n’est ajouté.

La 0.8.9 (build 31) répartit les contrôles de récursion entre quatre domaines
utilisant des autorités différentes. Les trois anciens domaines d’exemple
partageaient un opérateur : leur échec commun pouvait provoquer une reconnexion
globale injustifiée. Un succès frais indépendant empêche désormais cette
reconnexion ; une panne partielle ne purge pas les caches. Seul le SOA de chaque
nom de contrôle est invalidé, sans supprimer les autres réponses ni les clés.
Un silence UDP est aussi vérifié en TCP, avec des délais et une annulation bornés.
Les domaines bloqués et les zones privées ne servent pas à conclure à une panne.

Elle désactive aussi l’abandon automatique des réponses UDP après 1,9 seconde :
une autorité lente doit pouvoir faire parvenir une réponse valide au client,
au lieu de remplir le cache tout en laissant ce client expirer. Les limites de
requêtes, sockets et mémoire sont conservées. Le défaut est reproduit avec le
paquet 0.8.8 et le correctif vérifié avec des réponses A/AAAA retardées de 2,5 à
4 secondes, sur les deux familles IP.

La reprise réseau suit les sources réellement choisies par le noyau, plutôt que
les adresses de toutes les interfaces actives. Une interface AirDrop ou un pont
de VM inutilisé ne déclenche plus de reconnexion. Une absence de route diffère
la reprise jusqu’à son retour. Les renouvellements de racine réessaient les
commandes de contrôle et restaurent une configuration confirmée en cas d’échec ;
une racine expirée reste interdite. Une commande facultative du journal ne fait
plus arrêter la résolution. La mort du moteur est détectée sans attendre trois
contrôles périodiques. Aucun DNS tiers, cache expiré ou relâchement DNSSEC ajouté.

La 0.8.8 (build 30) distingue un contrôle indisponible d’une panne DNS réelle.
Une commande de contrôle lente est retentée pendant la mise en route au lieu
de faire quitter immédiatement le contrôleur. Une commande d’invalidation du
cache qui n’aboutit pas produit un résultat indéterminé, sans redémarrage DNS.
Un échec partiel ou une hausse de SERVFAIL ne vide plus les caches : seules les
pannes récursives confirmées déclenchent le nettoyage borné prévu. Le rapport
conserve les durées et motifs des contrôles publics fixes, ainsi que le dernier
échec après retour à la normale. Aucun historique de navigation n’est ajouté.
L’interface distingue contrôle partiel, contrôle indisponible et panne confirmée.

La 0.8.7 (build 29) renforce la reprise après veille et le retour tardif du réseau.
Le moteur est recréé en place, sans remplacer la session du contrôleur. Un réveil
pendant une opération est différé et une commande temporairement indisponible est
retentée. Une pause ou un arrêt volontaire garde toujours la priorité.

Le contrôle de santé de la 0.8.7 vérifiait les SOA DNSSEC de trois domaines publics réservés
aux exemples, après invalidation de leurs zones en cache. Une racine ou un TLD
encore accessible ne suffit plus. Les réponses d’échec et les informations de
serveurs injoignables sont purgées au retour du réseau puis, si nécessaire,
au plus une fois toutes les 30 secondes. Les autorités restent sondées après
un échec réseau. Les réponses valides des autres domaines restent en cache.
Un échec partiel est signalé sans provoquer de redémarrage global ; une panne
générale persistante conserve les tentatives espacées. Aucun DNS tiers de repli
ni assouplissement DNSSEC n’est ajouté.

La 0.8.6 conserve les corrections de reprise et de filtrage 0.8.2. Le code propre
de cette nouvelle distribution est proposé sous PolyForm Noncommercial 1.0.0.
Les composants tiers et les droits Apache antérieurs gardent leurs licences ;
voir `LICENSING.md`. Le dépôt des sources reste privé pour le moment.

Le contrôle de santé 0.8.6 vérifie aussi la récursion : une réponse locale ou une
racine en cache ne suffit plus. Des SOA publics de TLD sont demandés hors cache,
avec validation DNSSEC, dans une tâche bornée séparée du contrôle de l’app.
Deux contrôles complets en échec déclenchent une recréation du moteur en place.
Les nouvelles tentatives sont espacées en cas de panne persistante du réseau ;
aucun DNS tiers ni contournement de DNSSEC n’est ajouté. Le diagnostic inclut
l’état de santé et ses compteurs, sans noms de navigation ni historique.
Une erreur temporaire de sondage ne reste plus affichée après un sondage réussi.

Interface 0.8.6 (build 28) : le DoH est masqué, sans configuration de certificat
ni rappel Firefox. Le DNS système reste l’accès principal. Le serveur interne
reste compatible avec les installations précédentes.

Correctif macOS 0.8.3 (build 25) : l’activation volontaire réapplique localhost
même si un service réseau déjà enregistré a changé de DNS. La reprise passive
respecte les changements manuels. L’app indique les adresses DNS générales
réellement annoncées par macOS et propose une réparation sans redémarrer Unbound.
Un diagnostic indisponible ou vide n’est plus présenté comme un DNS externe.
Le numéro de build du moteur est vérifié pour demander sa mise à jour même
entre deux distributions 0.8.3. Préférences et certificat valide sont conservés.

Le correctif build 24 est conservé : le panneau de la barre de menus se ferme avant
l’ouverture des réglages, y compris pour les raccourcis DoH et résultat détaillé.
Le panneau peut ensuite être rouvert depuis l’icône. Le test de présentation
vérifie ces transitions depuis un panneau flottant visible ; les diagnostics
d’interface ne démarrent aucun service DNS.

Les distributions officielles sont signées Developer ID, puis l’app et le DMG
sont notarisés avant publication et munis de leurs tickets Apple.
Les huit composants Mach-O utilisent le même Developer ID, un horodatage
sécurisé et le hardened runtime. Gatekeeper accepte aussi une copie de l’app
avec une quarantaine de téléchargement simulée. La notarisation est un contrôle
de distribution Apple ; elle ne remplace pas un audit de sécurité.

Prototype natif SwiftUI/AppKit, contrôleur Rust et Unbound récursif local. La racine officielle est vérifiée hors ligne avec les ancres DNSSEC épinglées et un ZONEMD obligatoire avant activation. Aucun fournisseur récursif tiers par défaut, ni compte. Le service configure localhost une fois le moteur prêt et rend les DNS du réseau à l’arrêt.

## Essayer l’app

La version 0.8.2 rétablit automatiquement le moteur après la veille ou un
changement des adresses réseau, même si le partage LAN est désactivé. Le
contrôleur reste ouvert, les préférences et le certificat DoH sont conservés.
Une notification de réveil ne réactive jamais un DNS volontairement en pause.
Les connexions sortantes et les échecs temporaires en mémoire sont recréés ;
la première résolution après cette reprise peut donc être plus lente.

Ouvrir le paquet de la version souhaitée, puis glisser **KORBEN DNS.app** vers Applications et ouvrir cette copie. La 0.8.29 demande la mise à jour du service pour installer son moteur. Les préférences sont conservées ; le DNS système n’exige aucun certificat. L’identifiant du paquet et les chemins internes restent inchangés.

## Version commune — 0.8.29

La version produit est commune à macOS, Windows et Linux. Elle est définie dans
`../korben-dns-version.json` ; le build refuse les manifestes ou lockfiles divergents.
Pour la prochaine version, modifier ce fichier puis exécuter
`python3 ../korben_dns_version.py --sync` depuis ce dossier. La commande `--check`
contrôle la cohérence sans écrire. Mettre aussi à jour les guides de distribution
avant de créer l’image : leur version est vérifiée par le script de packaging.

L’app et son contrôleur partagent la version 0.8.29 (build 47), en
conservant les correctifs de l’audit 0.5.1. Le filtrage facultatif, partagé avec
Windows et Linux, est décrit dans [FILTERING.md](../korben-dns-desktop/FILTERING.md).
Les blocages personnels ont été introduits en 0.8.0 ; le cycle de vie et les choix de démarrage de 0.7.0 sont conservés. Ces changements ne sont pas couverts par l’audit 0.5.1 ; voir [VALIDATION.md](../korben-dns-desktop/VALIDATION.md).

Une icône de bouclier apparaît dans la barre de menus, sans icône Dock ni fenêtre technique au démarrage. Cliquer sur le bouclier puis sur **Activer**. Si l’ancien prototype tourne encore, l’arrêter et le quitter d’abord. L’autorisation administrateur macOS installe une fois le moteur. **L’activation du DNS classique ne demande aucune autorisation de certificat.** Les activations/pauses suivantes passent par le contrôleur installé sans nouvelle autorisation. L’application ne lit ni ne conserve le mot de passe.

Le moteur est copié dans `/Library/Application Support/DNSPersonnel/Engine.app`, avec des fichiers appartenant à root et non modifiables par les utilisateurs ordinaires. Ses données système restent dans le même dossier. L’interface conserve son état temporaire et son registre de certificats publics dans `~/Library/Application Support/DNSPersonnel`, sans parcours de certificat ni rappel Firefox dans l’interface. Elle peut être déplacée dans Applications.

**Quitter** rend les DNS du réseau puis arrête Unbound, la garde et le contrôleur avant de fermer l’app. Une fermeture forcée de l’interface est détectée par PID, propriétaire et date de création du processus ; elle termine aussi la session et rend les DNS du réseau. Le LaunchDaemon est à la demande, sans démarrage au boot : un socket local réservé au propriétaire le réveille à l’ouverture de l’app. **Désactiver** rend les DNS du réseau et libère les ports DNS, mais garde le contrôleur au repos tant que l’app est ouverte. Fermer les réglages laisse l’app dans la barre de menus. Les mécanismes de garde restent actifs pendant la session. Aucun programme ne garantit l’absence de panne.

Par défaut, après la première réponse du moteur local, le service installe `127.0.0.1` et `::1` sur les services Wi-Fi/Ethernet actifs. Une activation qui échoue avant cette réponse ne touche pas aux DNS du Mac. Les DNS précédents sont enregistrés avant modification. La désactivation, la fermeture et l’ouverture en pause les restaurent ; seules les valeurs localhost posées par l’app sont rétablies. Un arrêt par launchd sans l’app et la désinstallation laissent localhost configuré. Les clients DoH doivent être reconfigurés manuellement avant arrêt.

Certains réseaux répondent eux-mêmes à toute requête DNS, quelle que soit l’adresse visée, et refusent les requêtes non récursives envoyées aux autorités. La récursion directe y est impossible. Quand le contrôleur mesure ce refus, il rend au Mac les DNS du réseau et l’app affiche « DNS de l’opérateur utilisé » : le filtrage et la validation DNSSEC locale sont alors suspendus. Le moteur reste actif, continue de mesurer et reprend les DNS du Mac dès qu’une réponse récursive validée réussit. Une autorité seulement injoignable, un réseau absent ou un moteur défaillant ne déclenchent pas ce retour.

La récursion directe a besoin d’un chemin utilisable vers les autorités ; changer le DNS configuré ne supprime pas une interception de ce chemin. Le secours intégré joint un résolveur choisi en DNS over TLS (port 853) ; il ne chiffre pas lui-même tous les échanges directs avec les autorités. Cette option est désactivée par défaut (Réglages → Général → « Quand l’opérateur impose son DNS », sélecteur « Sur ces réseaux »). Le sélecteur propose « DNS de l’opérateur (par défaut) », « DNS tiers chiffré » avec Quad9 (Suisse), DNS4EU (UE), Cloudflare (États-Unis) ou Google (États-Unis), chacun en variante sans filtrage, ou « Serveur personnel… » : un nom TLS, de une à quatre adresses IP et un certificat d’une autorité publique. Unbound ne fait confiance qu’aux autorités publiques de `/etc/ssl/cert.pem` : les certificats ajoutés au trousseau ne sont pas reconnus. Google peut transmettre une partie de l’adresse IP aux serveurs faisant autorité (EDNS Client Subnet) ; l’app l’indique dans le sélecteur. Avant de réinstaller une version plus ancienne, repassez le sélecteur sur « DNS de l’opérateur » : les versions plus anciennes ne lisent pas ce réglage.

Le secours n’intervient que lorsque l’interception est mesurée. Le Mac garde alors KORBEN DNS : filtrage, noms privés et validation DNSSEC restent locaux, et le résolveur choisi voit les requêtes à la place de l’opérateur. Le menu dit toujours qui résout, par un badge (« Résolution souveraine », « Résolution déléguée à Quad9 » ou à tout autre fournisseur choisi, « Résolution par votre opérateur ») et une icône de barre des menus propre à chaque cas ; en mode opérateur sans secours, il propose « Choisir un DNS tiers chiffré… ». Le moteur revérifie la récursion directe toutes les dix minutes et à chaque changement de réseau, et la reprend dès qu’elle fonctionne. Si le port 853 est bloqué ou si le résolveur échoue, l’app revient au DNS de l’opérateur. Quitter le mode chiffré vide le cache, pour qu’aucune réponse fournie par le tiers ne soit servie comme souveraine.

`unbound-checkconf` vérifie la configuration avec des copies des zones de filtrage réduites à leur en-tête (`filters/check/`). Une grande liste abonnée lui prenait l’essentiel de son délai de cinq secondes. Unbound charge toujours les zones complètes.

Le retour du secours vers la récursion directe est transactionnel : les réponses des autorités parentes autorisent seulement un essai, puis au moins deux zones publiques distinctes doivent répondre avec des SOA fraîches validées par DNSSEC. L’état reste non confirmé pendant cet essai, qui peut prendre quelques secondes. Un échec ou une reconfiguration rétablit le secours ; un arrêt explicite reste prioritaire. Les requêtes en cours sont annulées avant la purge du cache pour empêcher une ancienne réponse du tiers de le remplir après cette purge.

**Tester la connexion** interroge le moteur local et, en parallèle, l’API système de macOS sur un nom aléatoire sous `dns-personnel.test`, servi uniquement par l’app. Le nom unique et son TTL nul évitent qu’un ancien cache réussisse le test. Si l’API système ne répond pas en huit secondes ou si une interrogation précédente est encore bloquée, le contrôle système reste non concluant. Le résultat du moteur local reste disponible. Le test ne certifie que le chemin de la requête système de contrôle, pas les DNS propres de chaque navigateur, proxy ou VPN. Les détails sont dans Réglages → Activité.

**À propos et aide → Exporter un diagnostic** affiche un aperçu du JSON local
avant l’enregistrement. L’app demande `diagnose --summary`, qui ne lit pas les
journaux ni le plan réseau détaillé. Elle ajoute le résultat daté du dernier test,
sans le nom saisi ni le libellé du fournisseur. Les sondes fixes ont leurs propres
cibles publiques et locales, visibles dans le fichier. La commande `diagnose`
sans cette option conserve le rapport technique complet : le relire avant partage.

## Doublons des domaines privés — 0.4.2

La création d’une extension déjà présente, ou d’un même nom associé à la même IP, est bloquée dès la saisie. Une indication discrète apparaît près du champ et le bouton d’ajout est désactivé. Le contrôle compare les noms sans tenir compte de la casse, des espaces périphériques et des points finaux, et compare les adresses IPv6 sous leur forme binaire. La protection est également appliquée dans l’action du modèle : un appel en double n’envoie aucune commande au moteur et ne modifie ni la configuration ni l’état d’erreur global. Plusieurs noms peuvent partager une IP ; un nom peut conserver plusieurs IP distinctes.

Les refus de saisie renvoyés par le moteur restent dans le formulaire ouvert, puis disparaissent quand on corrige la saisie. Ils ne se propagent plus dans le menu principal comme une panne du service. La validation de sécurité côté moteur reste inchangée.

## Réglages et langue — 0.4.1

La fenêtre redimensionnable utilise une barre latérale native : Général, Domaines privés, Activité, DNS via HTTPS, À propos et aide. Les cartes regroupent les commandes et leur explication ; les erreurs restent visibles, les opérations occupées désactivent les actions concurrentes. Les formulaires de création d’extension et de service sont des feuilles natives, vides par défaut, qui restent ouvertes avec leur saisie si l’enregistrement échoue. L’activité dispose d’un tableau filtrable avec nom, type, réponse, durée et heure.

La simplification retire le deuxième raccourci de test des réglages généraux, les panneaux de compteurs/cache/racine, le raccourci réseau macOS, la bascule de gestion manuelle des DNS et l’option secondaire d’enregistrement à l’apex dans le nouveau formulaire. Les compteurs et détails restent disponibles dans le rapport de diagnostic. La réparation n’apparaît qu’en cas d’échec, de mise à jour requise ou d’avertissement de certificat. La sécurité DNSSEC/ZONEMD, la récursion sans tiers, le cache, la supervision, le partage LAN et les configurations privées existantes sont conservés. Une ancienne configuration qui désactivait la gestion DNS peut être réactivée explicitement par « Utiliser pour ce Mac ».

La langue principale de macOS est évaluée au lancement : `fr`, y compris `fr-FR` et `fr-CA`, donne une interface française ; toute autre langue donne l’anglais, même si le français est deuxième dans les préférences. Aucun sélecteur n’est ajouté. Les textes du menu, réglages, formulaires, confirmations, aides, états de transition et messages connus du service passent par les catalogues natifs `fr.lproj`/`en.lproj`. Les noms de domaines, IP, noms de fichiers et données de protocole ne sont pas traduits. Une erreur inconnue d’un outil reste conservée comme preuve technique. Les composants natifs macOS conservent leur propre localisation système.

`scripts/localization_integration.py 'dist/KORBEN DNS.app'` lance des processus isolés en français France/Canada, anglais, allemand avec français secondaire et japonais. Aucun réglage de langue du Mac n’est changé. Les rendus des deux langues sont produits avec `scripts/appearance_integration.py 'dist/KORBEN DNS.app' --language fr` puis `--language en`. Les résultats sont dans `evidence/appearance/fr/` et `en/`.

## Identité et interface — 0.4.0

Le nom visible est **KORBEN DNS**, dans le menu, les réglages, le Finder et le disque d’installation. L’écran principal reprend les principes de la référence WARP fournie par le mainteneur : mascotte centrale, grand interrupteur, un état lisible et les réglages derrière la roue crantée. Le bébé est le dessin vectoriel original Korben, sans modification. Le bleu `#556D8D` et l’orange `#FF7B10` viennent du thème du site. Les vues clair/sombre sont natives SwiftUI/AppKit ; les noms privés et les informations techniques restent dans les réglages. La carte DNS affiche localhost et permet le partage LAN. Le résultat complet du test est accessible dans Activité.

L’interrupteur a une position gauche à l’arrêt, droite et bleue avec coche quand le moteur est actif, centrale avec contour orange et progression native pendant une transition. Le déplacement suit la préférence macOS de réduction des animations. Le bouton reste accessible au clavier et annonce son action et son état. Le texte orange vif est évité sur fond blanc ; les informations emploient des couleurs lisibles et des libellés explicites.

`scripts/brand_assets.py` convertit le SVG local en PDF vectoriel et en icône macOS ICNS pendant le build, avec `rsvg-convert`, `sips` et `iconutil`. Ces outils ne sont pas requis à l’exécution. La mascotte est embarquée ; l’app ne télécharge aucune image ou police. `scripts/appearance_integration.py 'dist/KORBEN DNS.app'` produit six états du menu et douze vues de réglages/formulaires par langue, dont les deux refus de doublon, avec des états de laboratoire, sans activer un service ni toucher au trousseau.

## Retour immédiat du bouton — 0.3.7

Au clic, le bouton affiche immédiatement un anneau bleu clair, l’indicateur de progression natif et **Activation en cours…**, **Désactivation en cours…** ou **Installation en cours…**. Cet état reste présent après l’acceptation de la commande : un instantané frais du service doit confirmer le moteur actif, ou le service en pause pour l’arrêt. Le bleu plein reste associé au moteur actif. Les anciennes réponses de sondage ne remplacent pas l’état pendant la transition ; les clics répétés et les changements concurrents sont désactivés.

Une erreur de commande rend la main avec son message ; un démarrage en échec propose **Réessayer**. L’attente de confirmation est bornée à 90 secondes après la commande, sans arrêter automatiquement un service éventuellement encore en démarrage. Les tests et autres réglages ne changent pas le bouton principal en animation d’activation. La progression utilise le contrôle natif de macOS et les libellés sont accessibles à VoiceOver.

## Ouverture des réglages — 0.3.4

La roue crantée ouvre explicitement une fenêtre AppKit hébergeant les vues SwiftUI. L’app demande l’activation, place la fenêtre devant les autres sur le bureau courant et la restaure si elle était réduite. La même fenêtre est réutilisée après fermeture ; l’app conserve son fonctionnement sans icône Dock. Le bouton ne dépend plus de `SettingsLink` et de la scène automatique de réglages.

## Cache et performances — 0.3.3

Le moteur active `prefetch` : une réponse en cache consultée dans les derniers 10 % de son TTL est rafraîchie en arrière-plan. `prefetch-key` avance les demandes de clés DNSSEC dès la rencontre d’un DS. Cela réduit les attentes sans désactiver DNSSEC, augmenter artificiellement les TTL ni servir les réponses expirées. Le préchargement est déclenché par les consultations ; l’app ne parcourt pas une liste de sites en arrière-plan.

L’ajout, la modification et la suppression d’une extension privée rechargent Unbound en conservant le processus, le cache public et les requêtes en cours. Seules les extensions privées modifiées sont invalidées. Un téléchargement de racine est toujours revérifié DNSSEC/ZONEMD ; si son empreinte est identique et que la racine locale est encore utilisée, le moteur n’est ni rechargé ni vidé. Une racine différente, une expiration ou la sortie du mode de repli conservent l’invalidation complète pour retirer les anciennes délégations et preuves négatives.

**Tester la connexion** compare deux passages, avec la durée rapportée par `dig`. Le premier peut déjà bénéficier du cache : ce test ne le vide pas et ne mesure pas le chargement complet d’une page web. L’activité facultative indique le temps côté moteur et distingue les requêtes passées par la récursion des réponses immédiates. Unbound marque aussi les réponses de zones locales comme immédiates ; elles sont donc affichées honnêtement sous **Cache ou réponse locale**. Les compteurs incluent les contrôles internes.

Le cache reste en RAM, avec les budgets précédents de 8 Mio pour les messages et 16 Mio pour les RRsets, hors surcoût du moteur. Une pause, un redémarrage ou une modification des interfaces d’écoute repart avec un cache vide. Aucun historique persistant, cache externe ni résolveur tiers n’a été ajouté. La première résolution d’un domaine inédit reste dépendante des autorités et du réseau.

## Partage et domaines privés

La case **Partager sur le réseau local** ajoute uniquement les adresses IPv4 RFC 1918 des interfaces physiques `enN` actives. Aucune écoute générique `0.0.0.0` ou IPv6 publique n’est ajoutée. Chaque écoute est limitée aux clients de son sous-réseau privé ; les autres sources sont refusées. Les interfaces Tailscale/utun, les adresses publiques et les masques débordant des réseaux privés sont exclus. L’app n’ouvre aucun port du routeur. Les adresses affichées se renseignent comme DNS sur les autres appareils ; le DoH demeure limité à localhost. Le pare-feu et les autorisations réseau macOS peuvent demander un accord. Un proxy ou un routeur qui réécrit les sources ne permet pas au serveur de connaître l’origine réelle : ne pas publier ce service via un tel relais Internet.

Réglages → Domaines privés permet de choisir une extension privée et ses enregistrements IPv4/IPv6, sans extension ni service préremplis. Les nouveaux services utilisent un nom et une IP ; les anciens enregistrements de l’extension seule restent conservés par le moteur. Les extensions publiques présentes dans la racine vérifiée et les noms réservés incompatibles sont refusés. Les noms absents de la zone privée reçoivent NXDOMAIN localement, sans fuite de recherche publique. La création DNS ne fournit pas de certificats HTTPS aux services.

Réglages → Activité permet d’observer au maximum cinq minutes et 200 réponses DNS, en mémoire uniquement. L’observation est désactivée par défaut ; son arrêt et son expiration effacent la liste. Les contrôles internes peuvent y figurer. Les journaux d’erreurs ne reçoivent pas les lignes de requêtes/réponses du moteur.

## Navigateurs et DNS du système

Le DNS local sur `127.0.0.1`/`::1` n’utilise pas de certificat et ne demande aucun paramétrage particulier du navigateur. Un navigateur qui impose son propre fournisseur DNS peut contourner les DNS de macOS : sélectionner le DNS du système pour utiliser KORBEN DNS.

L’ancien parcours DoH local a été retiré de l’interface. Le code de compatibilité et le nettoyage des anciens certificats restent présents pour les installations précédentes ; ils ne constituent plus un parcours de configuration proposé. Le secours chiffré optionnel décrit plus haut utilise DNS over TLS vers un résolveur choisi, avec validation de son certificat public.

## Tailscale et preuve d’utilisation

`100.100.100.100` et `fd7a:115c:a1e0::53` sont les résolveurs locaux de Tailscale. S’ils figurent dans les résolveurs généraux alors que `127.0.0.1` apparaît seulement dans les requêtes limitées à une interface, les DNS réseau locaux ne constituent pas le chemin général. Le panneau **DNS utilisés par ce Mac** distingue cette situation du simple état « moteur actif ».

Pour laisser macOS utiliser le résolveur personnel, décocher **Use Tailscale DNS settings** dans le menu Tailscale, ou utiliser `tailscale set --accept-dns=false`. Cela conserve la connexion VPN mais peut affecter les noms privés MagicDNS ; le prototype ne reconfigure pas ces routes automatiquement.

Les compteurs du diagnostic incluent les contrôles de santé ; ils ne prouvent pas à eux seuls quelle application a demandé un nom. Le DNS classique local utilise le port 53.

## Ce qui fonctionne

- Écoute sur boucle locale IPv4 et IPv6, UDP et TCP ; port 53 prévu avec autorisation macOS, port non privilégié pour les tests automatisés.
- Unbound 1.26.3, sans `forward-zone` public ni proxy DNS tiers hors secours chiffré optionnel ; cache et validation locale `validator iterator`.
- Installation à chemin fixe, protégée par les permissions macOS ; relance `launchd`, contrôle DNS périodique et garde surveillant les blocages. Quitter l’app arrête les composants ; une disparition forcée de l’interface est également détectée.
- Récupération de la racine via HTTPS vers InterNIC avec adresse de bootstrap explicite, nom TLS vérifié et proxy désactivé. Aucun DNS récursif tiers pour cette récupération.
- Vérification indépendante par ldns 1.9.2 : `-ZZ -k root.ds`, sans option de poursuite réseau `-S`. Les deux `Z` imposent à la fois ZONEMD et DNSSEC ; un seul `Z` aurait une sémantique plus permissive.
- Rejet des fichiers tronqués, trop grands, incluant des directives, altérés, non authentifiables ou en retour de série détectable.
- Générations locales et activation atomique du pointeur de copie ; empreinte SHA-256 et relecture à chaque démarrage.
- Actualisation en arrière-plan selon le refresh SOA ; un échec conserve la copie encore exploitable, sans prolonger ses échéances.
- Retrait de la zone locale avant l’échéance, reconfiguration sans cette copie et purge du cache. La récursion directe utilise alors les racines publiques ; le secours chiffré reste soumis au choix explicite décrit plus haut.
- Garde séparée : arrêt d’Unbound si le contrôleur disparaît, cesse d’actualiser son état, recule l’horloge ou conserve une racine au-delà de l’échéance.
- Aucun journal nominatif de requêtes activé par défaut ; diagnostic d’un nom uniquement à la demande.

La récursion doit contacter les autorités des domaines. Ces autorités peuvent être hébergées par un opérateur comme Cloudflare : cela ne correspond pas à lui déléguer la résolution récursive. Le prototype n’utilise pas son service public 1.1.1.1 ni un service équivalent.

Le transport récursif direct n’est pas universellement chiffré. Une copie racine n’est pas une copie de tous les sites et ne remplace pas les autorités des extensions/domaines. L’authenticité d’une copie ne prouve pas qu’aucune version plus récente n’existe.

## Limites de ce prototype

Le paquet cible **Apple Silicon et macOS 26.0+**. OpenSSL 3.5.9 LTS, libevent 2.1.13 et nghttp2 1.70.0 sont des bibliothèques statiques privées avec cette cible ; Unbound/ldns ont été compilés contre elles. Le build refuse une dépendance exigeant plus que macOS 26 et utilise le SDK 27. Aucune version Intel n’est fournie.

Le build local utilise par défaut une signature ad hoc ; le script accepte une identité Developer ID pour les paquets distribués. La notarisation Apple doit être vérifiée séparément pour chaque paquet final. L’installation vérifie la signature du paquet copié et protège ensuite l’arborescence. **Le contrôleur système et sa garde tournent comme root ; Unbound réduit ses privilèges vers le compte système dédié `_korbendns`.** Cette séparation permet à la garde de terminer un contrôleur root bloqué. Outre root, seul ce compte peut lire, par son groupe, la configuration d’Unbound et les zones de filtrage générées : noms privés, réseaux partagés, blocages et exceptions, ainsi que l’adresse et le nom TLS du résolveur chiffré (fichiers 0640, dossier `filters/` 0710). En mode temporaire, ces fichiers restent réservés au compte qui lance le contrôleur. L’installation d’une mise à jour restreint de même ceux laissés par une version précédente. Les changements depuis l’audit 0.5.1 demandent leur propre revue. L’intégration Service Management reste à finaliser. Le mode temporaire conserve l’ancien lancement à autorisation pour le bind initial, avec réduction des privilèges de la garde.

Les sondes réseau locales et les tests d’installation dans une VM couvrent des parcours distincts. Ils ne remplacent pas une vérification des dialogues d’autorisation, du redémarrage et de la veille sur une machine physique.

Les ancres DNSSEC sont épinglées à l’ensemble revu le 24 octobre 2026. Leur cycle de mise à jour/RFC 5011 n’est pas encore un mécanisme produit. Le bootstrap HTTPS initial utilise une seule adresse : si elle change ou devient inaccessible, une préparation peut échouer. L’import local reste possible ; aucune vérification TLS ou DNSSEC n’est désactivée pour contourner l’échec.

Le prototype ne gère pas encore automatiquement les VPN/split DNS, les mises à jour signées ou le P2P. La reprise automatique est testée par suspension des processus et changements réels de réseau ; la veille matérielle reste à qualifier. Un réseau bloquant la récursion UDP/TCP 53, un port occupé ou une installation cassée peuvent maintenir le service indisponible. Le secours chiffré est facultatif ; le retour aux DNS du réseau suspend le filtrage local.

## Construire

Prérequis développeur : macOS Apple Silicon, Command Line Tools/Swift, Rust/Cargo, Python 3.12+, GnuPG, make et autotools. `portable_deps.py` récupère les archives officielles épinglées par SHA-256 et construit les bibliothèques privées.

```sh
python3 scripts/bootstrap.py
cargo fetch --locked
cargo test --offline --locked
cargo clippy --offline --all-targets -- -D warnings
python3 scripts/build.py
```

Le bootstrap n’accepte que les archives d’Unbound et de ldns épinglées par SHA-256 dans `../release_signatures.py`. Il vérifie ensuite leurs signatures contre l’empreinte NLnet Labs épinglée, réextrait les sources et les compile dans `.runtime`. Il ne met pas à jour Homebrew et ne remplace pas l’Unbound déjà installé. La provenance des sources et leurs SHA-256 sont conservées dans `.runtime/provenance.json`. Les sources générées sous `vendor-build` sont recréées à chaque bootstrap.

La construction copie les outils DNS liés statiquement, le contrôleur, l’auxiliaire réseau, leurs licences et inventaires. Les téléchargements de construction utilisent le réseau de la machine, distinct du chemin de résolution de l’app. Le contrôleur est construit à partir de Cargo.lock.

`scripts/disk_image.py 'dist/KORBEN DNS.app' dist/KORBEN-DNS-0.8.29-macOS-arm64.dmg` crée une image HFS+ compressée en lecture seule, vérifie son checksum, la monte et compare tous les fichiers et permissions. Il lance ensuite l’interface depuis cette image, puis depuis une copie simulant l’installation. Chaque lancement doit produire un reçu `applicationDidFinishLaunching` avec le bon chemin, PID et numéro de version ; seuls ces processus de test sont ensuite fermés. L’image est aussi mise dans un ZIP de transport contenant seulement le `.dmg` et les instructions. Le guide provient de `INSTALLATION.txt`, avec contrôle de version pour éviter une ancienne procédure. Cela évite d’extraire ou synchroniser l’arborescence `.app` fichier par fichier. Le test ne déclenche aucune activation DNS et ne remplace ni la notarisation ni un essai sur le Mac cible. `package.py` reste disponible pour comparer un ancien ZIP contenant directement une app.

### Notarisation pour distribution directe

Utiliser la clé d’équipe App Store Connect configurée hors dépôt, avec
`xcrun notarytool submit "$archive" --key "$ASC_PRIVATE_KEY_PATH" --key-id "$ASC_KEY_ID" --issuer "$ASC_ISSUER_ID" --wait`.
Conserver l’identifiant de chaque soumission et exiger `Accepted` avant de poursuivre.

1. Soumettre une copie de l’app Developer ID archivée avec `ditto -c -k --keepParent`.
   Appliquer `xcrun stapler staple` puis `xcrun stapler validate` à la **copie de l’app**,
   pas au ZIP. Vérifier que `Contents/CodeResources` est lisible par tous (0644).
2. Créer le DMG avec `scripts/disk_image.py` à partir de cette copie et avec
   `KORBEN_DNS_SIGNING_IDENTITY` défini. Vérifier le ticket de l’app sur le volume monté.
3. Soumettre le DMG signé, puis lui appliquer `stapler staple` et `stapler validate`.
   Vérifier `hdiutil verify`, la signature stricte et Gatekeeper sur le DMG et l’app copiée.
   Calculer l’empreinte publique **après** insertion du ticket : le ZIP et le rapport
   produits par `disk_image.py` concernent le DMG avant notarisation.

## Interface en ligne de commande

Depuis ce dossier :

```sh
cargo build --offline --locked
target/debug/dns-personnel prepare
target/debug/dns-personnel serve --port 15353
```

Dans un autre terminal :

```sh
target/debug/dns-personnel status
target/debug/dns-personnel probe --name example.org --type A
target/debug/dns-personnel stop
```

Pour le service système, utiliser l’app signée Developer ID. Le mode temporaire en ligne de commande utilise un port non privilégié, comme 15353 ; `--authorize` n’est plus disponible. Pour vérifier/importer une copie officielle sans réseau : `verify --file CHEMIN` ou `import --file CHEMIN`. Le format accepté est le fichier officiel plat, sans includes ni directives. L’import applique les mêmes preuves et restrictions que le téléchargement.

`--state CHEMIN` permet un dossier privé distinct et court pour les sockets Unix macOS. Le mode temporaire `serve` ne change pas les DNS système. Seul le service système installé appelle l’auxiliaire SystemConfiguration à chemin fixe. Aucun changement direct de `/etc/resolv.conf` n’est effectué.

Pour exercer DoH sans installer de service ni ajouter de confiance système :

```sh
target/debug/dns-personnel tls-prepare
target/debug/dns-personnel serve --port 15353 --doh-port 18443
```

Puis `target/debug/dns-personnel doh-test --port 18443 --name example.org`. Ce diagnostic fournit explicitement l’autorité locale au client TLS, avec validation du nom et de la chaîne. Les commandes du paquet `install-service`, `service-info`, `service-start`, `service-stop` et `uninstall-service` pilotent l’installation fixe ; ne pas créer un LaunchDaemon pointant vers un exécutable situé dans Downloads ou dans un dossier synchronisé.

## Tests d’intégration

```sh
python3 scripts/integration.py --zone CHEMIN_VERS_UNE_RACINE_OFFICIELLE_RECENTE
python3 scripts/doh_integration.py --zone CHEMIN_VERS_UNE_RACINE_OFFICIELLE_RECENTE
python3 scripts/menu_integration.py --zone CHEMIN_VERS_UNE_RACINE_OFFICIELLE_RECENTE
python3 scripts/performance_integration.py --zone CHEMIN_VERS_UNE_RACINE_OFFICIELLE_RECENTE
python3 scripts/trust_integration.py
python3 scripts/settings_integration.py 'dist/KORBEN DNS.app'
python3 scripts/firefox_stability_integration.py --zone CHEMIN_VERS_UNE_RACINE_OFFICIELLE_RECENTE
```

Le banc vérifie la crypto avec le vrai fichier, altère des données, remplace l’ancre, retire la signature ZONEMD, vérifie UDP/TCP/IPv6, interroge un domaine public, raccourcit une durée locale et tue un contrôleur. Il compare aussi l’empreinte de la configuration DNS système avant/après.

`serve --isolate-root` interdit à Unbound de contacter les adresses racine présentes dans la copie vérifiée. Cela simule leur indisponibilité par politique locale ; ce n’est pas une panne mondiale ni une capture réseau externe. `--root-lease-seconds 15` raccourcit l’usage d’une copie pour tester le retrait ; cette option ne prolonge jamais une signature.

Les preuves générées se trouvent dans `evidence/integration.json` et le rapport humain dans `VALIDATION.md`. Le port 53 avec autorisation, la couverture de tous les logiciels et les performances de production ne font pas partie des succès automatisés revendiqués.

Le second banc ajoute `evidence/doh-integration.json` : certificat par installation, absence de clé de signature conservée, TLS, DoH HTTP/2 GET/POST, IPv6, erreurs de certificat/nom, compteurs, redémarrage après SIGKILL, reprise après SIGSTOP et respect d’un arrêt volontaire. Il installe puis retire uniquement un job launchd temporaire de l’utilisateur courant, sans confiance système.

## Références

- [DoH natif Unbound](https://unbound.docs.nlnetlabs.nl/en/latest/topics/privacy/dns-over-https.html).
- [Supervision launchd Apple](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingLaunchdJobs.html).
- [Réglages DNS du client Tailscale](https://tailscale.com/docs/features/client/manage-preferences).
- [Autorités système et Firefox](https://support.mozilla.org/en-US/kb/automatically-trust-third-party-certificates).

## Démarrage et absence de repli automatique — 0.8.2

L’ouverture à la connexion et le mode DNS à l’ouverture sont deux préférences
indépendantes. Le mode s’applique une seule fois par session de l’interface,
par une demande IPC authentifiée, avant le lancement du moteur. Les reprises
du contrôleur pendant la même session conservent l’état demandé par l’utilisateur.
En 0.8.2, la désactivation et Quitter laissaient les DNS sur localhost. Depuis,
ils rendent les DNS du réseau, comme l’ouverture en pause et la fin forcée de
l’interface (voir plus haut). Voir les guides d’installation et VALIDATION.md.

## Blocages personnels — 0.8.2

Réglages → Filtres → Mes blocages accepte un domaine exact, `*.exemple.org`
pour les sous-domaines ou `||exemple.org^` pour les deux. Sans téléchargement,
avec refus des doublons, suppression à chaud et priorité à Toujours autoriser.
Les regex et jokers hors du préfixe `*.` sont refusés. Voir [FILTERING.md](../korben-dns-desktop/FILTERING.md).
