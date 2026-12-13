# Validation de KORBEN DNS — 0.5.0

## Numéro commun aux trois OS — 0.5.0

26 octobre 2026. La version produit est définie dans
`../korben-dns-version.json` et vaut 0.5.0 pour macOS, Windows et Linux.
`../korben_dns_version.py --check` contrôle les manifestes Cargo, leurs lockfiles,
les métadonnées npm et Tauri. Les constructions officielles et les scripts de
préparation/distribution refusent une divergence. Le mode `--sync` applique le
numéro central aux métadonnées des trois OS. Trois scénarios sur une copie
temporaire prouvent le refus d'une divergence, sa correction et un passage de
version complet sans modification des dépendances tierces.

L'app macOS et son contrôleur sont reconstruits en 0.5.0, build 15. Les moteurs
installés de 0.3.5 à 0.4.2 restent compatibles avec leur certificat existant ;
l'alignement de numéro ne force pas de réinstallation. Les fonctions natives
restent celles de la 0.4.2. Le packaging n'ajoute plus de chemin de recherche de
bibliothèque privé aux exécutables entièrement liés aux bibliothèques système,
ce qui évite de dépasser l'espace disponible dans l'en-tête du contrôleur Rust.

Contrôles exécutés : 16 tests Rust, 13 scénarios Swift d'activation/formulaires,
fenêtre de réglages réelle et cinq lancements de langue (français France/Canada,
anglais, allemand suivi du français, japonais). La construction vérifie toutes
les cibles Mach-O : minimum macOS 26.0. Les contrôles du dépôt de développement
réussissent.

Le DMG passe son checksum natif ; ses 68 fichiers, leurs octets et permissions
correspondent au build. Les signatures ad hoc sont vérifiées et l'interface se
lance réellement depuis le disque monté puis depuis une copie d'installation,
avec deux reçus attestant la version 0.5.0. Les DNS système restent inchangés.
Les détails sont dans `dist/KORBEN-DNS-0.5.0-complet.verification.json`.
Les lancements ont lieu sur un hôte macOS 27 ; cette vérification ne constitue
pas un nouvel essai du paquet sur le MacBook de test sous macOS 26, ni une
notarisation.

Les preuves réseau des versions précédentes restent historiques. Cette livraison
de synchronisation des numéros ne prétend pas inclure les correctifs spécifiques
du portage Windows/Linux en cours d'audit.

## Refus des doublons — 0.4.2

Le formulaire détecte les doublons d’extensions et de couples nom/IP, affiche une indication secondaire près du champ et désactive l’ajout. L’action du modèle vérifie également le doublon avant toute commande. Les espaces, la casse et les points de présentation des noms sont normalisés ; des écritures IPv6 équivalentes sont reconnues. Une adresse distincte pour un même nom et une IP partagée entre deux noms restent acceptées. Un refus de configuration reste local au formulaire et conserve les enregistrements existants, sans message d’erreur dans le menu principal.

Les 13 scénarios du banc de contrôle passent, dont six nouveaux contrôles des actions réelles de création avec un service simulé : extension répétée, couple nom/IPv4 répété, IPv6 équivalentes, IP distinctes pour un nom, noms distincts pour une IP, et erreur de saisie limitée au formulaire. Les doublons ne déclenchent aucune commande, ne passent pas le modèle en état occupé et conservent le service actif. Les captures natives des deux formulaires en doublon sont inspectées en français et en anglais. Les deux langues et les cinq configurations de langue système passent le contrôle de localisation. Les catalogues contiennent désormais 320 entrées chacun. Les contrôles du dépôt de développement réussissent.

Le moteur et le protocole de configuration restent inchangés ; les moteurs 0.3.5 à 0.4.1 sont conservés sans renouvellement du certificat. Construction release sans avertissement, cible macOS 26.0+. Les contrôles n’activent pas de service système et ne changent ni le DNS ni la confiance TLS de l’hôte. La vérification de distribution est dans `dist/KORBEN-DNS-0.4.2-complet.verification.json` ; les résultats réseau des versions antérieures restent historiques ci-dessous.

## Réglages simplifiés et langues — 0.4.1

La fenêtre native est redimensionnable (900 × 650 points initialement, minimum 840 × 600), avec cinq rubriques et des formulaires de domaine/service séparés. Les anciennes options secondaires ont été retirées de l’interface : bascule de gestion manuelle des DNS, création à l’apex, compteurs de cache/racine et raccourci réseau. Le test reste accessible depuis le menu et l’onglet Activité ; son doublon dans Général a été retiré. La réparation n’apparaît qu’en cas de problème détecté. Aucun changement du moteur récursif, de sa validation, de son cache ou de sa supervision n’est requis. Les moteurs 0.3.5 à 0.4.0 restent compatibles avec leur certificat existant.

Les deux catalogues natifs contiennent chacun 318 entrées ; leurs paramètres de format correspondent. Le choix se base sur la première langue du système, sans sélecteur ajouté. Le banc `localization_integration.py` lance le paquet dans cinq environnements isolés : `fr-FR`, `fr-CA`, `en-US`, `de-DE` avec français secondaire, `ja-JP`. Il vérifie la langue réelle des cinq rubriques, l’attente d’activation, un texte avec substitution d’adresse, les erreurs du service et une erreur imbriquée. Résultat : français dans les deux premiers cas, anglais dans les trois autres. Les préférences du Mac ne sont pas modifiées. Une erreur technique inconnue reste affichée telle quelle ; les dialogues fournis par macOS gardent leur localisation système.

Le banc d’apparence produit 32 PNG : six états du menu et dix vues des réglages/formulaires pour chaque langue. Les principales vues sont inspectées en français et en anglais, avec présentation claire/sombre, champs vides et aide DoH. La capture utilise la taille intrinsèque des formulaires (440 points de large), des fonds adaptatifs opaques et les vraies vues SwiftUI. L’état de laboratoire n’est pas une preuve de fonctionnement du moteur sur le MacBook de test. Les rendus sont rangés dans `evidence/appearance/fr/` et `en/`.

Les sept scénarios du contrôle du bouton/enregistrement réussissent : attente immédiate, clic concurrent ignoré, confirmation différée d’activation et d’arrêt, nouvelle tentative après erreur, attente bornée, formulaire conservé après refus et liste mise à jour après succès. Le contrôle des réglages confirme visibilité, fermeture/réouverture, réutilisation de la fenêtre, guide DoH sélectionné et absence d’icône Dock. Le focus est enregistré sans être garanti par ce lancement automatisé. Les contrôles du dépôt de développement réussissent ; ils incluent 1 007 tests et 39 évaluations sans échec.

Construction release macOS 26.0+ sans avertissement. Le DMG passe son checksum ; ses 68 fichiers et permissions correspondent au build signé localement. L’interface se lance depuis le disque monté et depuis une copie simulant l’installation. Les guides français et anglais sont inclus. Ces contrôles d’interface ne modifient ni le DNS système ni la confiance des certificats. Les validations DNS/DoH et Firefox précédentes restent documentées plus bas ; cette version ne rejoue pas inutilement les tests réseau pour une modification de présentation. La validation du paquet de distribution est dans `dist/KORBEN-DNS-0.4.1-complet.verification.json`. Les lancements ont lieu sur l’hôte macOS 27 ; le nouvel écran reste à essayer sur le MacBook de test sous macOS 26.

## Identité et présentation — 0.4.0

Le nom d’application, son icône, le menu, la fenêtre de réglages et le disque de distribution utilisent KORBEN DNS. Le SVG original du bébé et la palette du thème Korben sont intégrés localement. Le nouvel interrupteur conserve le contrôle de confirmation introduit en 0.3.7 : l’animation commence au clic et ne signifie pas que le moteur est déjà actif. L’apparence claire/sombre et la préférence de réduction des animations sont prises en charge. Le résultat détaillé des tests reste dans Activité.

Le banc de rendu natif `appearance_integration.py` produit six vues à 360 points de largeur : arrêt, actif, attente, actif sombre, partage LAN et erreur. Il vérifie le chargement réel du PDF de la mascotte, la taille des vues et l’état d’attente, puis exporte les PNG pour inspection visuelle. Il ne pilote aucune autre application et ne démarre aucun service système. Les vues de laboratoire ne prétendent pas montrer la connexion réelle du MacBook de test.

Les identifiants et chemins techniques restent ceux des versions précédentes pour préserver le service et le certificat installés. Le moteur et la confiance DoH ne sont pas modifiés ; les moteurs 0.3.5 à 0.3.7 restent acceptés par l’interface.

Résultats : construction release sans avertissement ; cinq scénarios de contrôle du bouton réussis ; six rendus natifs inspectés visuellement en clair/sombre, avec attente, LAN et erreur. Le contrôle de mise en page a permis de retirer un débordement du contour de l’interrupteur et de rendre l’aide LAN entièrement lisible. L’écran simple mesure 360 × 617 points, le partage développé 360 × 678. Les réglages s’ouvrent, se ferment et se réouvrent avec le nouveau titre. Le nom du paquet et son icône ICNS sont vérifiés. Les contrôles du dépôt de développement réussissent.

Le DMG passe son checksum ; les 64 fichiers et leurs permissions correspondent au build ; les signatures locales sont valides ; le lancement natif réussit depuis le disque monté et depuis une copie simulant l’installation. Ces essais sur l’hôte macOS 27 ne changent ni le DNS système ni le trousseau et ne remplacent pas un essai de la nouvelle interface sur le MacBook de test. Le banc conserve explicitement les limites de focus de l’hôte.

## Retour immédiat et confirmation du moteur — 0.3.7

Le bouton quittait son état occupé dès le retour de `service-start` ou de l’installateur, avant que le service soit nécessairement prêt. L’état de transition est désormais publié au clic et conservé jusqu’à un instantané frais confirmant la demande. Le bouton présente un anneau bleu clair, la progression native et un libellé précis. L’arrêt attend explicitement la phase `paused`. La confirmation est bornée à 90 secondes après la commande ; une erreur rend les commandes disponibles et un échec d’activation propose une nouvelle tentative. Un numéro de génération empêche un sondage démarré avant le clic de republier un état ancien.

Le banc `power_integration.py` exerce la vraie méthode `Model.power` avec des réponses de service retardées : retour immédiat, double clic ignoré, commande acceptée sans fin prématurée de l’attente, confirmation active, attente de pause, échec avec nouvelle tentative de démarrage, et fin bornée d’une transition non confirmée. Aucun service réel ni certificat n’est touché par ce banc. Le moteur DNS et les règles de confiance sont inchangés ; les moteurs 0.3.5/0.3.6 restent compatibles.

Les cinq scénarios passent. La construction release et le banc Swift ne produisent aucun avertissement de compilation. Le banc de fenêtre passe aussi l’ouverture, la fermeture/réouverture et l’accès au guide DoH. Les contrôles du dépôt de développement réussissent. Le DMG passe son checksum, les 62 fichiers et leurs permissions correspondent et les deux lancements GUI depuis le disque puis après copie réussissent. Les reçus enregistrent l’hôte macOS 27 ; ces contrôles ne simulent pas le clic humain sur le MacBook de test et n’y installent pas la nouvelle interface.

## Configuration DoH facultative — 0.3.6

Le mainteneur confirme que le DoH 0.3.5 fonctionne sur le MacBook de test après avoir quitté complètement Firefox puis l’avoir relancé. Le test supplémentaire local avec Firefox 158.0.1 dans un profil jetable atteint aussi `https://korben.info` par le DoH de l’app ; les types A, AAAA et HTTPS reçoivent NOERROR avec validation AD.

La version 0.3.6 modifie le parcours : l’activation et la mise à jour du service ne déclenchent plus l’autorisation du certificat. Le DNS classique n’en a pas besoin. Dans Avancé, le guide DoH replié par défaut explique l’authentification HTTPS et annonce avant l’autorisation la fermeture complète de Firefox avec ⌘Q. Il accompagne la copie de l’URL et la relance, puis distingue le test du serveur local de la configuration personnelle du navigateur. Une nouvelle autorisation réussie crée un rappel persistant, retiré par l’acquittement de l’utilisateur. L’app ne ferme pas le navigateur et cet acquittement ne constitue pas une vérification de Firefox.

Le moteur 0.3.5 reste accepté : la mise à jour de l’interface ne renouvelle pas son certificat et n’impose pas une nouvelle relance de Firefox. Les primitives de confiance, le format du certificat et le moteur DNS restent identiques. Les instructions du disque et du ZIP proviennent désormais du même fichier versionné `INSTALLATION.txt`.

Résultats : construction release ciblant macOS 26.0 réussie ; 15 tests Rust réussis ; fenêtre native ouverte, fermée puis réouverte avec le guide DoH sélectionné et déplié ; contrôles du dépôt de développement réussis. Le reçu de présentation enregistre aussi les limites de focus de l’hôte, sans prétendre simuler un clic humain. Le DMG passe son checksum, les 62 fichiers et leurs permissions correspondent, les signatures sont valides et les deux lancements GUI depuis le disque et après copie réussissent. SHA-256 du ZIP : `598b0a6ff17c7607b0ba13a42d59989fb96df1560574d491b13f8fb8183dc8f7`.

Les tests DNS/DoH complets de 0.3.5 restent les preuves du moteur inchangé ; ils ne sont pas présentés comme de nouveaux essais 0.3.6. Aucun test de cette version ne déclenche le dialogue d’autorisation ni ne modifie le trousseau ou les DNS système de l’hôte. Le parcours guidé complet reste à exercer par l’utilisateur.

## Firefox, état du service et extensions privées — 0.3.5

Le diagnostic fourni par le mainteneur le 25 octobre montre le DNS classique fonctionnel et validé DNSSEC, les résolveurs généraux de macOS sur localhost, et de nombreux `tlsv1 alert unknown ca` issus de Firefox. Le PID Unbound reste le même sur l’extrait fourni : ce rapport ne prouve pas des redémarrages répétés. Le code Mozilla refuse explicitement les règles macOS comportant `kSecTrustSettingsPolicyString` ; c’était le format utilisé par notre autorisation locale.

Le nouveau certificat d’autorité comporte des **nameConstraints X.509 critiques** : DNS localhost, IP exactes 127.0.0.1 et ::1. La règle utilisateur macOS reste limitée à SSL, mais ne contient plus les contraintes de politique refusées par Firefox. La CA ne signe qu’un certificat serveur aux SAN locaux ; sa clé de signature est supprimée. Un marqueur de schéma protégé empêche d’autoriser l’ancien format avec les nouvelles règles. La migration remplace l’ancien certificat pendant la mise à jour du service et demande une nouvelle autorisation native. Les anciennes empreintes publiques sont conservées pour leur révocation ciblée. Aucune confiance globale ni validation TLS permissive n’est ajoutée.

La publication de l’état système se faisait par renommage d’un fichier mode 600, suivi d’un passage en 644. Entre les deux, l’interface de l’utilisateur pouvait échouer à le lire. Les permissions finales sont maintenant appliquées sur l’inode temporaire avant publication, même avec l’umask restrictive de launchd. Le même correctif protège la publication de la configuration. Le bouton reflète l’intention activée/en pause et ne transforme plus une réponse temporairement absente en demande de réactivation.

Le watchdog observe désormais l’absence de progression pendant 15 secondes avec une horloge monotone, plutôt qu’un âge mural de six secondes. Les expirations de racine et les retours d’horloge restent bloquants. Les statistiques ne sont plus une cause d’arrêt. Le contrôle DNS est strictement local, sans récursion publique, avec délai de 500 ms et trois échecs consécutifs avant arrêt. La reprise après un véritable gel prolongé est toujours testée avec launchd.

Les champs d’extension et de service sont vides et le texte d’exemple personnalisé a été retiré de l’interface, des erreurs et des instructions. Les zones que l’utilisateur a enregistrées ne sont pas supprimées. Le bouton **Tester le DoH local** et le diagnostic exporté vérifient aussi TLS et HTTP/2, sans prétendre inspecter le magasin de confiance personnel de Firefox.

Résultats : **15 tests Rust**, format et Clippy ; **15 contrôles récursion/intégrité**, **12 DoH/launchd**, **15 menu/domaines/partage**, **8 performances**, **8 contrôles natifs de certificat**, tous réussis. Un test lit l’état en boucle pendant 100 publications et ne voit ni permission privée transitoire ni contenu partiel. Les tests macOS de confiance ne modifient aucun trousseau.

Le nouveau banc `firefox_stability_integration.py`, avec **Firefox 158.0.1 réel**, réussit six contrôles :

- En DoH strict sans repli natif, un profil jetable contenant uniquement la CA de test résout un nom privé unique et charge notre page web locale.
- Un autre profil sans CA n’atteint pas cette page et provoque la véritable alerte TLS unknown ca. Son attente est bornée, le refus attendu n’est pas présenté comme une navigation réussie.
- Le moteur continue de répondre avec son socket de statistiques indisponible pendant 12 secondes.
- Une pause SIGSTOP de huit secondes du contrôleur conserve le moteur ; le test séparé de gel prolongé déclenche toujours sa reprise.
- **90,33 secondes** d’activité DNS/DoH gardent les deux PID identiques, avec **124 requêtes DoH supplémentaires** dans la dernière phase.
- Les DNS système et les profils personnels Firefox ne sont pas modifiés.

Limites : le test Firefox importe la CA uniquement dans ses profils NSS jetables ; il ne prouve pas le dialogue d’autorisation ni le réimport automatique du trousseau sur le MacBook de test. L’import de certificat système passe les tests natifs de chaîne et les règles sont conformes au traitement Mozilla, mais l’accord interactif reste à exercer par l’utilisateur. Les réponses à IP privée sont autorisées uniquement dans le profil de laboratoire : Firefox les refuse par défaut en DoH ; cette option et son périmètre sont expliqués dans l’aide Avancé. Le banc n’installe pas de service root sur l’hôte et ne promet pas une absence de panne.

Sources : [Mozilla EnterpriseRoots.cpp](https://github.com/mozilla-firefox/firefox/blob/main/security/manager/ssl/EnterpriseRoots.cpp), [certificats tiers Firefox](https://support.mozilla.org/en-US/kb/automatically-trust-third-party-certificates), [préférences TRR Mozilla](https://raw.githubusercontent.com/mozilla-firefox/firefox/main/modules/libpref/init/StaticPrefList.yaml).

La fenêtre de réglages 0.3.5 passe aussi le banc natif d’ouverture/réouverture. L’image de distribution et le ZIP passent le contrôle des 62 fichiers, permissions et signatures, le checksum du disque et deux lancements GUI sur l’hôte macOS 27. Le ZIP a pour SHA-256 `7a43f36b5c33e49e88ebbd70c7699996098919a69da12ff6452b8d5455b59c29`. Aucun texte d’exemple personnalisé n’est présent dans les deux exécutables livrés. Les contrôles du dépôt de développement réussissent.

## Correction du bouton de réglages — 0.3.4

Le mainteneur signale que la roue crantée de la barre de menus n’ouvre rien. Le bouton utilisait `SettingsLink` et une scène `Settings` dans une app `LSUIElement`. La correction remplace ce chemin par un bouton appelant directement la création/réutilisation d’une `NSWindow` qui héberge `SettingsView` via `NSHostingController`. L’app demande son activation, restaure la fenêtre réduite et la place devant les autres sur le bureau courant. La fermeture n’en détruit pas le contenu ; une nouvelle ouverture réutilise la même fenêtre. L’app conserve la politique accessoire sans icône Dock.

Le moteur et le protocole n’ont pas changé fonctionnellement. L’interface 0.3.4 accepte donc le moteur 0.3.3 existant sans provoquer de réinstallation, rotation de certificat ni perte du cache. Les versions antérieures restent proposées à la mise à jour.

Le banc `scripts/settings_integration.py dist/DNSPersonnel.app` lance la vraie interface avec un argument de diagnostic explicite. Il exerce la même méthode de présentation que le bouton et vérifie une fenêtre visible de 650 × 600, capable de prendre le focus, l’absence de doublon lors des ouvertures répétées, sa fermeture/réouverture et la réutilisation de la même fenêtre, sans icône Dock. La configuration DNS du Mac reste identique. Aucun service ni certificat n’est installé par ce test.

**Limite :** l’automatisation externe de l’interface a échoué avec un délai dépassé. Le test natif n’est donc pas un clic physique sur la roue. Sur cet hôte, son lancement programmatique laisse `app_active` et `settings_key` à `false`, même si `settings_visible` et `settings_can_become_key` sont vrais. Le code demande l’activation et affiche la fenêtre indépendamment ; le focus après un vrai clic sur le MacBook de test reste à confirmer. Ces états sont conservés sans les transformer en réussite dans `evidence/settings-integration.json`.

Les 14 tests Rust, le format et Clippy ainsi que les contrôles du dépôt de développement réussissent. La nouvelle interface compile pour macOS 26.0 minimum. Les résultats DNSSEC/DoH/cache de la version précédente restent les preuves du moteur inchangé ; ils ne sont pas présentés comme rejoués à l’occasion de ce correctif UI.

Le paquet 0.3.4 passe la vérification du checksum de l’image, des 62 fichiers, de leurs permissions et de leur signature. Deux lancements réels depuis le volume puis sa copie d’installation attestent la version 0.3.4 et la disponibilité de l’exécutable, sans activation DNS. Le ZIP de transport a pour SHA-256 `da7ea57dc646a8037a26b544a1f0b35ff7ddd83ba78c2000d4c95af64be2bfdc`.

## Cache et diagnostic de latence — 0.3.3

`prefetch` et `prefetch-key` sont activés. Le moteur ne redémarre plus pour ajouter, modifier ou supprimer une extension privée : `fast_reload` garde les caches et les requêtes en cours, puis seules les extensions modifiées sont invalidées. Une racine téléchargée et revérifiée à l’identique ne déclenche plus de rechargement ni de purge. La nouvelle commande `refresh-root` permet de demander ce contrôle asynchrone via le socket privé du contrôleur ; `--system` vise le service installé.

Les garde-fous restent actifs : racine différente ou expirée ⇒ purge complète ; pas de TTL artificiellement augmenté ; pas de réponse expirée ; pas de cache tiers importé ni de persistance des domaines consultés. Pause/redémarrage et changement d’interfaces d’écoute perdent encore le cache. Le cache personnel sur disque reste une étape ultérieure.

L’activité conserve la durée et le drapeau fournis par les vraies réponses Unbound. Le drapeau immédiat couvre aussi les zones locales : l’interface affiche **Cache ou réponse locale**, sans prétendre distinguer ces deux cas. Les réponses ayant nécessité le chemin récursif sont indiquées séparément. Le test de connexion effectue deux requêtes successives avec les durées rapportées par `dig` ; il ne purge pas le cache et ne prétend pas garantir que le premier passage est froid.

Validation exécutée le 25 octobre 2026 : **14 tests Rust**, format et Clippy sans avertissement ; **15 contrôles d’intégrité/récursion**, **12 DoH/launchd**, **15 du menu/domaines/partage**, **8 nouveaux contrôles de performance**, tous réussis. Lors de cette exécution, le test UDP/TCP vers l’adresse IPv4 privée de l’hôte a également réussi ; il n’était pas bloqué par le pare-feu comme dans l’ancienne exécution. Cela ne remplace pas un test depuis un autre appareil. Les contrôles du dépôt de développement réussissent.

`evidence/performance-integration.json` contient les nouveaux résultats :

- Autorité de laboratoire avec délai volontaire de 120 ms : première réponse **130,85 ms**, médiane de 20 réponses en cache **0,125 ms**, p95 **0,150 ms**. Ce contraste mesure le bénéfice du cache dans ce laboratoire, pas un gain avant/après sur Internet.
- Une consultation en fin de TTL revient en **0,251 ms** et déclenche une véritable requête de rafraîchissement en arrière-plan ; le contenu renouvelé est ensuite servi.
- Une réponse à TTL court expirée est remplacée par la nouvelle adresse de l’autorité, sans servir l’ancienne valeur périmée.
- Les ajouts/modifications/suppressions privés gardent le même PID Unbound et les données publiques en cache.
- Un second téléchargement officiel avec vérification DNSSEC/ZONEMD et empreinte inchangée garde ce cache et le PID.
- Les observations réelles distinguent récursion et réponse immédiate, avec durées ; les noms observés n’apparaissent pas dans les fichiers de logs ; les DNS du Mac sont identiques avant/après.

L’image 0.3.3 et son ZIP ont été vérifiés : **62 fichiers** identiques avec leurs permissions et leur signature, checksum de l’image valide, deux lancements réels de l’interface depuis le disque puis une copie d’installation. Les deux reçus attestent la version 0.3.3 sur l’hôte macOS 27. Aucun service DNS système ni certificat n’a été installé pendant ces essais ; l’essai de cette nouvelle version sur le MacBook de test sous macOS 26 reste à faire.

## Correction de l’autorisation du certificat 0.3.2

Le mainteneur confirme que l’interface 0.3.1 s’ouvre sur le MacBook de test, puis que l’activation échoue avec `SecTrustSettingsSetTrustSettings: The authorization was denied since no user interaction was possible`. L’installation appelait `security add-trusted-cert` depuis un processus root lancé par AppleScript. Cet appel ne pouvait pas présenter la seconde autorisation de confiance et interrompait l’installation avant la création du LaunchDaemon. L’échec concorde avec le cas décrit par Apple DTS dans https://developer.apple.com/forums/thread/671582.

Le contrôleur Rust n’appelle désormais plus les commandes d’ajout/retrait de confiance. La génération des certificats reste dans l’installation protégée, mais la confiance est demandée directement dans le processus GUI de l’utilisateur avec Security.framework. L’autorisation par utilisateur est limitée à SSL et aux noms `127.0.0.1`, `::1` et `localhost`. Les fichiers source doivent être réguliers, appartenir à root et être non modifiables par les autres utilisateurs ; la chaîne est validée localement avant import. Aucune règle d’AuthorizationDB, aucun magasin système de confiance global et aucune validation TLS ne sont affaiblis.

Le service DNS est installé avant cette demande. L’exception/cancellation du certificat est traitée comme un état DoH restant à autoriser, avec bouton de reprise ; elle n’exécute pas d’arrêt du service. La désinstallation et la rotation révoquent les autorisations enregistrées via le même contexte interactif. La suppression d’un import utilisateur est limitée à sa référence persistante et son certificat exact. Des copies publiques héritées dans le trousseau Système peuvent subsister sans confiance après un ancien échec.

Vérifications 0.3.2 : **12 tests Rust**, format/Clippy ; **7 contrôles natifs de certificats** réussis (trois noms locaux, refus d’un mauvais nom, d’une autre CA, d’une CA non autorisée et d’un fichier invalide), avec empreintes des réglages de confiance utilisateur/administrateur identiques avant et après ; **12 contrôles DoH/launchd** rejoués avec succès sans import système. L’app compile avec Security.framework et son minimum macOS reste 26.0.

**Le dialogue réel d’accord/refus de confiance n’a pas été exercé sur l’hôte** : les tests n’ont ajouté aucun certificat à ses trousseaux. Le comportement de l’autorisation et l’installation système complète restent à confirmer sur le MacBook de test. Le banc natif valide les chaînes avec des ancres explicites en mémoire pour ses seuls tests ; il vérifie aussi qu’une CA fraîche n’est pas annoncée comme déjà approuvée par le système. Cela ne prétend pas remplacer le consentement réel ni garantir tous les magasins de certificats des navigateurs.

Le paquet image 0.3.2 passe de nouveau la comparaison des 62 fichiers, des permissions et de la signature, et les deux lancements GUI (volume monté puis copie d’installation) produisent leurs reçus. Les tests d’image ne déclenchent ni installation système ni autorisation de certificat.

## Historique de distribution

## Correction de distribution 0.3.1

Le MacBook de test signale le même refus après la distribution ZIP 0.3.0. La vérification demandée au mainteneur dans Finder établit que **Contents/MacOS est vide ou absent dans la copie qu’il essaie d’ouvrir**. L’archive source contient pourtant ce dossier et le binaire signé. L’absence du lanceur suffit à expliquer le refus d’ouverture ; l’origine exacte de cette différence de copie/réception n’est pas établie. L’hypothèse de notarisation n’explique donc pas à elle seule cet incident.

La livraison 0.3.1 est une image disque HFS+ complète et en lecture seule. Le ZIP contient uniquement cette image et les instructions, pour que l’extraction ne recrée pas directement l’arborescence de l’app. Le nom de l’app dans le disque est `DNSPersonnel.app`, avec `CFBundleExecutable=DNSPersonnel` et `Contents/MacOS/DNSPersonnel` effectivement présent et exécutable. La version affichée et la comparaison d’upgrade viennent désormais du numéro du paquet ; le build lit la version Cargo.

Contrôles exécutés par `scripts/disk_image.py` : checksum natif de l’image valide, comparaison de **62 fichiers**, empreintes et permissions identiques dans la construction, le volume monté et la copie d’installation ; signatures ad hoc valides aux trois emplacements ; démarrage réel de l’interface depuis le volume puis depuis la copie. Les deux processus ont écrit un reçu à l’événement `applicationDidFinishLaunching`, avec leur version 0.3.1, chemin d’exécutable et PID distincts ; ils étaient encore actifs deux secondes après le reçu et ont ensuite été fermés individuellement. Les DNS système étaient identiques avant et après.

Les reçus indiquent **macOS 27**, système de l’hôte. **L’exécution sur macOS 26 n’est toujours pas attestée.** La cible Mach-O et le minimum déclaré restent 26.0 ; la signature reste ad hoc, sans Developer ID ni notarisation. Le reçu est produit seulement avec l’argument de test explicite `--launch-check CHEMIN` et n’active pas le service DNS.

Les 12 tests Rust passent à nouveau et les contrôles de format/Clippy restent conformes. Le moteur DNS, les réglages réseau et les fonctions LAN/DoH ne sont pas modifiés par cette correction ; la portée et les limites des essais 0.3 ci-dessous restent applicables.

## Validation fonctionnelle 0.3.0

État du 25 octobre 2026. Les sections 0.2 et 0.1 ci-dessous sont historiques.

## Résultats 0.3

- **12 tests Rust**, format et Clippy avec avertissements interdits conformes.
- **15 contrôles de récursion/intégrité** et **12 contrôles DoH/launchd** rejoués avec succès sur la version 0.3, sur ports non privilégiés. Racine série 2026102500, SHA-256 `9874f9629e0cec8550094b64fd30ed0c7c20a834dafee1816529946c86fdfb75`.
- Nouveau banc : **14 contrôles réussis, un contrôle LAN bloqué et non compté comme réussi**. Pause libérant le port, reprise avec le même PID, reconfiguration, domaines privés IPv4/IPv6, NXDOMAIN privé, observation opt-in, absence de lignes nominatives dans les fichiers de logs, effacement à l’arrêt de l’observation, 256 requêtes simultanées, écoute réelle sur l’adresse privée sans wildcard et absence de changement des DNS système.
- Douze requêtes publiques mêlant A/AAAA/HTTPS sur microsoft.fr, mozilla.org, example.org et korben.info ont reçu NOERROR après reconfiguration. Korben.info a aussi fourni une réponse DNSSEC AD. Une première tentative limitée à quatre secondes a expiré ; les essais suivants utilisent les délais de récursion à cache froid du banc de référence. Cela ne prouve pas que la panne réseau du MacBook de test est résolue.
- L’écoute LAN est constatée par `lsof` et sa configuration limite les sous-réseaux autorisés. **Le trafic client LAN UDP/TCP n’est pas validé** : une connexion TCP et un échange UDP indépendants vers la propre adresse privée de l’hôte expirent aussi, alors que le pare-feu macOS est activé. Le banc enregistre `passed: null` pour cette couverture. Aucune règle du pare-feu n’a été changée.
- L’auxiliaire SystemConfiguration compile, ses cinq contrôles de restauration passent et son plan de services s’exécute sans changement système. **L’application/restauration effective en root reste non exercée**, ainsi que le parcours administrateur, la confiance système et le redémarrage physique.
- L’interface menu/paramètres compile pour macOS 26. Un processus GUI 0.3 lancé sur l’hôte macOS 27 est resté actif ; aucune validation visuelle du menu ou des écrans n’est revendiquée. L’essai sur le MacBook de test sous macOS 26 reste nécessaire.
- Les contrôles du dépôt de développement réussissent. Le premier essai sandboxé de l’un d’eux était limité par EPERM sur ses sockets locales ; la relance autorisée a réussi.

## Compatibilité et réception du paquet

Toutes les dépendances C ont été reconstruites en copies privées statiques avec une cible 26.0 : OpenSSL 3.5.9 LTS, libevent 2.1.13-stable et nghttp2 1.70.0, puis Unbound 1.26.2 et ldns 1.9.2. Les sources DNS sont vérifiées par signatures NLnet Labs ; les autres archives officielles ont des SHA-256 épinglés et un inventaire embarqué. Le build contrôle tous les Mach-O et refuse une exigence supérieure à macOS 26. Aucun chemin Homebrew runtime n’est requis.

Le paquet 0.2.1 copié directement dans un dossier synchronisé était complet et sa signature ad hoc était valide sur l’hôte ; son GUI y a démarré. Cela ne donne pas la cause certaine du message « endommagée ou incomplète » sur le MacBook de test : réception partielle, permissions locales et politiques de sécurité restent à distinguer. Aucun certificat Developer ID n’est disponible ici et l’évaluation Gatekeeper rejette le paquet ad hoc. Un ZIP de transport est donc produit avec ditto, extrait à nouveau et vérifié octet par octet avec permissions et signature ; le contrôleur extrait est exécuté. Cette vérification ne constitue pas une notarisation ni une preuve d’ouverture sur la cible.

## Limites des nouvelles fonctions

Le DNS système est géré seulement par le service installé, sur les interfaces physiques Wi-Fi/Ethernet activées. La sauvegarde précède les changements ; une restauration compare les DNS actuels à ceux de l’app pour préserver un changement ultérieur. Les entrées localhost d’une ancienne configuration sont retirées du jeu restauré pour éviter un DNS mort. Un arrêt qui échoue à restaurer le réseau conserve le moteur. Les clients DoH et les VPN restent des configurations distinctes.

Le test de chemin système utilise un nom aléatoire à TTL nul sous `dns-personnel.test`, via `getaddrinfo`. RFC 6761 §6.2 prévoit que les API système transmettent `.test` au résolveur configuré. Le moteur sert ce nom en local ; une réponse attendue prouve le chemin de cette requête, sans certifier tous les logiciels. Ce parcours complet reste à exercer après activation du DNS sur le Mac cible.

Le partage n’ajoute que les adresses RFC 1918 de `enN` et leurs sous-réseaux entièrement privés ; il exclut utun/Tailscale, les adresses publiques, les wildcards et les écoutes IPv6 LAN. Les clients extérieurs sont refusés par ACL. Aucun port de routeur n’est ouvert. Un proxy ou une traduction de source peut masquer l’origine réelle ; la restriction n’est pas une garantie contre une publication volontaire par un relais externe.

L’activité est désactivée par défaut, limitée à cinq minutes/200 réponses en mémoire et effacée à l’expiration ou l’arrêt d’observation. L’interface et la collecte ne fournissent aucune attribution certaine par application. Les extensions privées doivent être distinctes des TLD de la racine validée et des noms réservés incompatibles. Elles ne créent pas de certificat HTTPS.

## Archive : validation 0.2.0

État du 25 octobre 2026. La section 0.1 conservée plus bas est historique.

## Résultats actuels

- **9 tests unitaires** réussis ; format Rust et Clippy avec avertissements interdits conformes.
- **15 contrôles de récursion/intégrité** réussis avec la racine série **2026102500**, SHA-256 `9874f9629e0cec8550094b64fd30ed0c7c20a834dafee1816529946c86fdfb75`.
- **12 contrôles supplémentaires DoH/persistance** réussis, dont un vrai job `launchd` temporaire indépendant de l’interface, sur des ports non privilégiés.
- Interface native compilée ; paquet signé ad hoc, avec bibliothèques relocalisées et licences.
- Vérification du moteur pris dans le paquet : DoH HTTP/2 avec TLS validé, réponses DNSSEC AD pour la racine et `korben.info`, adresses racine distantes interdites, puis arrêt propre (`evidence/packaged-runtime-v2.json`). Inspection de 10 fichiers Mach-O, sans dépendance absolue vers Homebrew (`evidence/package-check-v2.json`).
- Contrôles du dépôt de développement terminés avec un code de sortie 0 ; ses tests passent, avec leurs cas ignoré/TODO historiques.

L’inspection des en-têtes Mach-O a aussi révélé un minimum macOS **27.0** pour les composants C de cet environnement. Le paquet 0.2 le déclare désormais correctement, au lieu de déduire sa compatibilité du seul code SwiftUI ciblant 14+. Une construction pour des macOS plus anciens exige des dépendances reconstruites et une validation dédiée.

Le banc de base reste décrit dans `evidence/integration.json`. Le nouveau banc est décrit dans `evidence/doh-integration.json` :

| Contrôle nouveau | Résultat |
|---|---|
| Autorité par installation | Certificats distincts, clé de signature supprimée après émission |
| Démarrage sans interface | Job launchd lançant le contrôleur et Unbound |
| DoH POST | TLS vérifié, HTTP/2, DNSKEY avec AD, adresses racine distantes interdites |
| DoH GET | Base64url standard, IPv4 et IPv6, réponses authentifiées |
| Nom TLS incorrect | Rejet par le client |
| Autorité étrangère | Rejet par le client |
| Mauvais endpoint HTTP | Réponse non réussie |
| Compteurs | Requêtes globales et DoH observées dans Unbound |
| Contrôleur tué par SIGKILL | Nouveau PID lancé par launchd, DoH répondant de nouveau |
| Contrôleur gelé par SIGSTOP | Garde terminant le contrôleur, reprise launchd puis réponse DoH |
| Arrêt volontaire | Absence de relance immédiate |
| Configuration du Mac | DNS inchangés ; aucune confiance système installée par les tests |

Le premier essai de reprise a révélé un état « actif » obsolète pendant un changement de processus. La preuve d’état inclut désormais le PID du contrôleur, sa présence, son heartbeat et la disponibilité du socket de contrôle ; le banc attend le nouveau PID réellement prêt avant de requêter DoH. La reprise après arrêt brutal et après gel a ensuite réussi.

Le certificat TLS est vérifié explicitement par le client des tests, sans option insecure, sans ajout dans le trousseau du Mac. Les requêtes DoH restent entièrement traitées par Unbound natif avec nghttp2 ; aucun proxy récursif tiers n’a été ajouté. Les échanges vers les autorités ne deviennent pas universellement chiffrés.

## Installation système : portée et limites de validation

Le code d’installation copie le paquet sous un chemin fixe de `/Library/Application Support/DNSPersonnel`, refuse les liens/fichiers spéciaux, protège les fichiers par propriété root, vérifie la signature du paquet copié, installe un LaunchDaemon root et une autorité TLS propre à la machine. En 0.2.0, Unbound réduit ses privilèges vers l’utilisateur de l’installation (vers le compte système dédié `_korbendns` depuis la 0.8.19) ; le contrôleur et sa garde système restent root. L’arrêt volontaire renvoie un succès afin que `KeepAlive/SuccessfulExit=false` le respecte. Le job est relancé au démarrage du Mac. La garde termine aussi un contrôleur gelé pour permettre sa reprise par launchd.

**Le parcours administrateur complet n’a pas été exercé sur la machine cible** : copie système, ajout/retrait effectifs de confiance, service root sur 53 et redémarrage physique du Mac restent à essayer depuis le bouton d’installation. Les tests d’intégration utilisent un LaunchAgent temporaire sous l’utilisateur courant et les mêmes contrôleur/moteur, sans prouver les permissions et l’intégration du service système root. Les captures du mainteneur confirment seulement le bind et la résolution sur 53 de la version 0.1.

L’interface 0.2 compile, mais sa nouvelle présentation n’a pas reçu de vérification visuelle automatisée. Le paquet est un prototype ad hoc, sans Developer ID, notarisation ni audit de l’auxiliaire privilégié. La gestion du renouvellement annuel du certificat requiert une autorisation macOS et l’actualisation des imports manuels éventuels. Aucune promesse de compatibilité avec tous les magasins de certificats n’est faite.

Deux tests de configuration couvrent le cas fourni par le mainteneur : Tailscale comme résolveur général avec localhost seulement limité à une interface, et résolveur local général avec Tailscale limité à un domaine privé. Le diagnostic observe la configuration annoncée par macOS ; il ne certifie pas la route de tous les logiciels, VPN ou proxys. Les compteurs incluent les contrôles de santé et ne sont pas une attribution par application.

L’absence de panne n’est pas garantie. Une installation cassée, des permissions incorrectes, une expiration TLS, une panne réseau ou un port déjà occupé peuvent interrompre le service. La version ajoute la supervision et des états explicites, sans bascule silencieuse vers un fournisseur tiers et sans modifier automatiquement les DNS du Mac ni ceux de Tailscale.

## Archive : validation de la version 0.1

Date : 24 octobre 2026. Environnement exercé : macOS Darwin 27, Apple Silicon arm64, Swift 6.4 et Rust 1.89. Le binaire cible macOS 14+, sans validation d’une matrice de versions.

## Résultat

Le moteur récursif et le paquet embarqué ont fonctionné sur des ports non privilégiés de boucle locale. L’interface SwiftUI compile et le paquet passe la vérification de signature locale. **La vérification visuelle est restée bloquée par le verrouillage du Mac. Le dialogue administrateur et l’écoute réelle sur le port 53 n’ont pas été validés.** Aucun réglage DNS système n’a été modifié.

L’archive est un prototype de développement signé ad hoc, sans notarisation. Elle ne constitue pas un installateur de production.

## Composants et chaîne de vérification

- Unbound **1.26.2**, construit en copie privée ; l’installation Homebrew existante n’a pas été remplacée.
- ldns **1.9.2**, vérification hors ligne avec `ldns-verify-zone -ZZ -V 0 -k root.ds` : DNSSEC et ZONEMD obligatoires, sans poursuite réseau `-S`.
- Archives NLnet Labs vérifiées par OpenPGP contre l’empreinte épinglée `231018690C4D903EF419146AA144323DEAACDF45`. URLs, versions et empreintes des archives sont conservées dans les preuves de construction et dans l’app.
- Ancres DS racine 20326 et 38696, distribuées dans les sources. La maintenance automatique de ces ancres reste à développer.
- Racine officielle essayée : série **2026102400**, SHA-256 du fichier `dcbe59050b59146b5a05d4680ac83ff24708aa590b240a0fa48d71914d14acb5`.
- Acquisition HTTPS InterNIC avec bootstrap IP explicite, vérification du nom TLS, sans proxy ni appel à un résolveur récursif public pour cette acquisition.

## Tests réussis

`cargo fmt --check`, les **5 tests unitaires**, puis Clippy avec avertissements interdits passent. Les tests portent sur le rendu de la configuration sans forwarder/écoute externe, l’injection de directives, les dates DNSSEC, les fichiers avec includes et l’arithmétique des séries DNS.

Le banc réel `scripts/integration.py` a réussi **15 contrôles**, décrits dans `evidence/integration.json` :

| Contrôle | Résultat observé |
|---|---|
| Racine officielle | DNSSEC et ZONEMD obligatoires acceptés |
| Glue modifiée | Rejet |
| Signature ZONEMD retirée | Rejet |
| ZONEMD retiré | Rejet |
| Directive include | Rejet |
| Fichier tronqué | Rejet |
| Mauvaise ancre de confiance | Rejet |
| Configuration native active | Aucun forwarder récursif |
| DNSKEY de la racine | Réponse locale NOERROR avec AD, adresses racine distantes interdites |
| Boucle locale | TCP et IPv6 fonctionnels, en complément d’UDP IPv4 |
| Domaine public example.org | Réponse récursive NOERROR avec AD, adresses racine distantes interdites |
| Arrêt demandé | Libération du port local |
| Échéance de la copie | Retrait de l’auth-zone et purge du cache |
| Contrôleur tué par SIGKILL | Garde arrêtant Unbound |
| Configuration DNS du Mac | Empreinte identique avant et après |

L’interdiction des adresses racine est réalisée par `do-not-query-address` dans Unbound, avec les 26 adresses extraites de la copie vérifiée. Ce test n’est ni une capture réseau indépendante ni une panne mondiale. Les autorités des extensions et des domaines restent accessibles.

Le test d’échéance raccourcit uniquement la durée locale d’usage à 15 secondes ; il ne prolonge ni ne fabrique aucune signature. Le contrôleur retire la copie avant l’échéance, puis utilise les racines publiques directement. La garde impose un arrêt si le contrôleur ne respecte plus son délai ou disparaît.

Une première résolution à cache froid a dépassé un délai de 8 secondes. Le banc a été exécuté avec reprises et un délai total plus long ; cela ne valide aucune promesse de latence. Le diagnostic de l’app permet également une reprise.

## Paquet macOS

- Compilation du contrôleur Rust en release et de l’app native SwiftUI/AppKit réussie.
- Outils DNS et bibliothèques OpenSSL/libevent inclus ; inspection de **9 fichiers Mach-O**, sans dépendance runtime absolue vers Homebrew.
- Licences, provenance des sources DNS et inventaire des dépendances Rust embarqués.
- `codesign --verify --deep --strict` réussi après relocalisation des bibliothèques et signature ad hoc.
- Test séparé du contrôleur **pris dans le paquet** : import de la racine, démarrage sur le port 15357, réponse DNSKEY avec AD alors que les adresses racine sont interdites, puis arrêt propre.
- Syntaxe des scripts Python vérifiée.

L’app conserve ses données dans le dossier Application Support de l’utilisateur. Aucun service système permanent n’est installé et aucun DNS réseau n’est activé automatiquement.

## Contrôles du dépôt

Les contrôles du dépôt de développement ont terminé avec un code de sortie 0. La suite des outils rapporte 1007 succès, un test ignoré et un cas TODO, sans échec ; les évaluations et la calibration terminent également sans erreur. Ces contrôles vérifient le dépôt de développement, pas le comportement DNS.

## Essais restant à faire

1. Déverrouiller le Mac et vérifier visuellement la fenêtre, la barre de menus, les états et l’accessibilité.
2. Démarrer depuis l’app sur le port 53, exercer le dialogue macOS, vérifier le propriétaire des processus et les réponses UDP/TCP IPv4/IPv6. Le refus d’autorisation doit aussi être exercé.
3. Après ces vérifications, essayer l’utilisation manuelle de `127.0.0.1` et `::1` comme DNS système, puis restaurer les réglages avant l’arrêt. Le prototype actuel laisse cette action à l’utilisateur.
4. Tester longuement les actualisations réelles, veille/réveil, changement de réseau, VPN, portail captif et conflits du port 53.
5. Préparer un auxiliaire installé et protégé, la notarisation, les mises à jour signées et la maintenance des ancres avant toute distribution publique.

Les règles privées dans l’interface, le P2P et les versions Windows/Linux restent hors de ce prototype. La récursion directe n’est pas universellement chiffrée, et une copie racine ne contient pas les zones des domaines.
