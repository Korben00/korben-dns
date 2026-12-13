# KORBEN DNS 0.8.19 — migration et contrôles avant diffusion

Version candidate, build macOS 43. Ces indications concernent les sources, pas les téléchargements en ligne.

## Avant la mise à jour

- Si le relais HTTPS ou son adresse d’amorçage utilise `localhost`, la boucle locale ou une adresse de liaison locale, changer la destination ou désactiver le relais avant la migration. Les adresses privées du LAN restent possibles.
- Sur macOS, utiliser l’app signée pour mettre à jour le service. La CLI temporaire ne permet plus l’élévation par `--authorize`. Les anciens scénarios qui pilotent le service par CLI ne valident plus la session graphique.
- La migration macOS conserve la clé serveur DoH et son certificat. Elle restreint les droits de la clé sans la renouveler. Le compte non interactif `_korbendns` utilisé par le moteur reste présent après désinstallation.
- Avec le partage LAN actif, la limite Unbound de 500 requêtes par seconde par IP concerne aussi la boucle locale. Vérifier la charge cumulée des applications locales.

## Accès au service système

Sur macOS, le service contrôle l’utilisateur et l’identité Developer ID de l’app. Sous Windows et Linux, le contrôle repose sur le compte et le binaire installé, sans vérification cryptographique de sa signature. Sous Linux, il vérifie notamment le propriétaire et les permissions du chemin. Sous Windows comme sous Linux, ce contrôle ne suffit pas à distinguer l’app d’un autre programme lancé sous le même compte, qui peut donc piloter le service comme elle, réglages compris (notamment zones privées, listes, relais) : la frontière de sécurité est le compte propriétaire de l’installation. Sur ces deux plateformes, la CLI privilégiée conserve les commandes de maintenance `Stop` et `Shutdown`. L’attachement exige le PID du client lui-même.

## Résultats du 13 décembre 2026

Sur macOS 26.6.2 ARM64 en VM Tart, migration depuis le build 42 vers le 43 avec les deux apps signées. L’app a démarré le service et Unbound a tourné sous `_korbendns`. Les empreintes des trois fichiers PEM sont inchangées. Après `reload`, la sonde DNS classique et la requête DoH sur HTTP/2 avec vérification par la CA locale ont renvoyé `127.0.0.53`.

Après retrait du service, une installation neuve a passé le scénario `bash scripts/ui_lifecycle_vm.sh --disposable-vm` depuis le projet macOS. Ce test exige une VM jetable avec session graphique, interface Ethernet, sudo non interactif et app signée dans Applications. Il vérifie le démarrage en pause, le démarrage actif, `fast_reload`, la fermeture normale, la fermeture forcée et la désinstallation. Les DNS Ethernet sont revenus à leur état initial. Le test appelle les commandes d’installation privilégiées dans la VM, pas le dialogue d’autorisation graphique. Il ne valide ni Gatekeeper ni la notarisation.

Sur Ubuntu 24.04 ARM64 en VM Tart, tests du DEB avec systemd, systemd-resolved et la véritable interface Tauri sous Xvfb. La première désinstallation a laissé la copie du moteur sous `/opt/korben-dns`. Après correction du script de retrait et reconstruction des paquets, la migration 0.8.18 → 0.8.19 a été rejouée : service actif, résolution système de la sonde vers `127.0.0.53`, puis suppression du moteur et de son état. La sortie de `resolvectl dns` après retrait correspond à celle du démarrage de la VM. Cette comparaison ne prouve pas la conservation de réglages transitoires ajoutés après démarrage. Sous Linux, la fermeture seule conserve intentionnellement la politique DNS locale ; elle ne remplace pas une restauration explicite.

Sur macOS, Apple a accepté l’app 0.8.19 (build 43) et le DMG arm64 sans signaler de problème. Tickets agrafés et validés, signatures contrôlées, Gatekeeper « Notarized Developer ID » sur les copies en quarantaine. Le DMG monté contient les 81 fichiers de l’app signée inchangés et son ticket. Le ZIP d’installation a été reconstruit après agrafage. Empreintes SHA-256 et reçus Apple dans `prototypes/dns-personnel-macos/dist/KORBEN-DNS-0.8.19-macOS-arm64.verification.json`. Pas de lancement de l’interface sur l’hôte.

Sur un autre clone Ubuntu 24.04 ARM64 sous Tart, installation neuve du DEB validée. Sur Debian 13 amd64 sous QEMU (TCG dans une VM Tart Ubuntu ARM64), migration 0.8.18 → 0.8.19 puis réinstallation après retrait validées. Dans chaque cas, interface Tauri non privilégiée sous Xvfb et service actifs, sonde système et requête directe sur localhost à `127.0.0.53`, retrait du moteur et de son état, sortie de `resolvectl dns` identique après désinstallation. Les essais émulés ne mesurent pas les performances sur matériel x86-64.

Sur Fedora 44 en VM QEMU dans Tart, RPM x86-64 (TCG) et ARM64 (KVM) testés avec dépendances et systemd. Migration 0.8.18 → 0.8.19 et réinstallation après retrait réussies sur les deux architectures. Interface Tauri sous Xvfb et service actifs, interface root 0755, résolution système et directe de la sonde à `127.0.0.53`, retrait du moteur et de son état, DNS restaurés selon `resolvectl dns`.

Réserve Fedora ARM64 : sous TCG, `systemctl` a dépassé le délai lors de l’installation du service 0.8.18. Après passage à KVM, la première migration sur ce disque a démarré les deux services sans que la sonde système réponde comme attendu. Après retrait, la réinstallation 0.8.19 et une nouvelle migration ont passé les contrôles sans modifier les binaires. La cause du premier échec reste indéterminée. Refaire le scénario de reprise après installation interrompue avant publication.

### Windows avant correction

Windows 11 ARM64 (10.0.26300.9457), VM Tart neuve, NSIS x64 non signé sous émulation. Installation silencieuse, service installé via le moteur élevé et interface Tauri en session interactive limitée. Migration 0.8.18 → 0.8.19 avec interface ouverte : CA inchangée, marqueur ProgramData détenu par SYSTEM ou Administrateurs, contrôle total réservé à ces deux identités. Le contrôle de conservation de `preferences.json.enabled` échoue : valeur passée de vrai à faux après fermeture de l’interface. La préférence de démarrage de l’interface est distincte. À la réouverture, service actif et sonde directe et système à `127.0.0.53`. Premier retrait réussi, adresses DNS identiques à l’état initial.

Réinstallation 0.8.19, fermeture forcée de l’interface, réparation `install-service --repair` et réouverture réussies. Pause et reprise depuis l’interface, résolution système puis DoH via le curl livré et la CA locale (HTTP/2, 200, réponse terminée par `127.0.0.53`). L’import dans le magasin utilisateur n’est pas exposé dans les réglages testés et reste non validé, comme Windows x64 natif.

**Blocage avant diffusion Windows** : après ce parcours, `uninstall.exe /S` renvoie 0 mais après 120 s et deux contrôles ultérieurs le service reste enregistré et arrêté, moteur et marqueur encore présents, adresses DNS différentes des valeurs initiales. Une deuxième invocation du désinstalleur supprime le service, le moteur et le marqueur et rétablit les adresses initiales selon `Get-DnsClientServerAddress`. Cause non déterminée. Reproduire en journalisant le résultat du processus de retrait interne et la restauration réseau ; ne pas conclure sur le seul code de sortie du lanceur.

### Windows après correction — 13 décembre 2026

Nouvelle VM Tart Windows 11 ARM64 française, même build. Installateur x64 NSIS non signé, SHA-256 `adc215f8e14562dd649ab5ca0a065937444114d2917b6bdd7a1a77e42c302024`. L’installateur relève l’état avant fermeture et le moteur le rétablit avant démarrage. L’expiration de l’attente sans interface ne réécrit plus cet état. La préférence « Activer le DNS à l’ouverture » reste indépendante.

Le moteur interroge le gestionnaire de services Windows sans analyser la sortie localisée de `sc query`. La restauration dispose de 90 secondes et relit les DNS après écriture pour attendre la prise en compte du changement. L’origine exacte de l’échec initial n’a pas été isolée. Les trois parcours suivants ont réussi dès la première désinstallation silencieuse. Les durées indiquent l’attente après sortie du lanceur NSIS, par intervalles de deux secondes. Chaque retrait a été contrôlé par absence du service, du moteur et du marqueur, puis comparaison des adresses DNS par interface et famille avec l’état avant installation.

- Migration active 0.8.18 → 0.8.19 : CA identique, état actif immédiatement puis après 45 secondes sans interface, résolution directe et système après réouverture ; retrait en 88 secondes.
- Installation neuve, fermeture forcée, réparation, réouverture, pause et reprise par l’interface, sonde système et DoH HTTP/2 avec CA locale ; retrait en 84 secondes.
- Migration depuis 0.8.18 en pause : état toujours désactivé après migration, avant réouverture ; retrait en 20 secondes.

Les 11 contrôles PowerShell incluent la confirmation DHCP tardive sans réécriture, la conservation de la sauvegarde en cas d’échec et le respect des modifications manuelles. Pas de test x64 natif ni d’import dans le magasin de certificats Windows.

### Windows — complément de qualification du 13 décembre 2026

ZIP Windows x64 vérifié (CRC et SHA-256 `38091c79f1e3bc161963bd2b31523a7928120da9b0e0e75e74bb34c409dd4324`). L’installateur extrait est identique à celui testé ci-dessus. Nouvelle installation dans une VM Tart Windows 11 ARM64 française, build 10.0.26300.9457. `Get-AuthenticodeSignature` indique `NotSigned` pour le lanceur NSIS x86, le moteur AMD64 et l’interface AMD64. Pas de validation sur matériel x64 natif. La confiance TLS locale ne signe pas les exécutables.

Service, interface et sondes DNS directe et système opérationnels. Le pilote `core/examples/trust_user.rs` compilé en x64 a appelé `trust::user` en session limitée avec le certificat public de la VM, comparé au SHA-256 du marqueur public. Ce test ne couvre ni l’obtention par IPC ni le déclenchement dans les réglages. Après confirmation Windows, certificat présent dans `CurrentUser\Root`, absent de `LocalMachine\Root`.

Sans `--cacert`, le curl Schannel livré échoue en mode strict (`CRYPT_E_NO_REVOCATION_CHECK`, 0x80092012). Avec `--ssl-revoke-best-effort` comme dans le moteur, toujours sans `--cacert`, la requête DoH sur 127.0.0.1:8443 aboutit en HTTP/2, statut 200, réponse 127.0.0.53. Ne pas généraliser aux clients imposant une vérification de révocation stricte.

Deux tentatives de retrait avec confirmation tardive ont échoué (pilote : code 101 ; certificat toujours présent). La limite de 15 secondes pour `certutil` est une cause possible, non confirmée. Avec confirmation rapide, retrait réussi et absence vérifiée dans les deux magasins. Désinstallation en une tentative : après 84 secondes, service, moteur et marqueurs public et privé absents, adresses DNS identiques à l’état initial.

### Windows — nouvelle émission et confirmation tardive, 13 décembre 2026

Paquet local non signé testé en VM Tart Windows 11 ARM64 (x64 émulé). SHA-256 NSIS `4cb658f6ea4c66642610e7388ebc124d7074bc9ccd915fe9fa5bbc989c6298d9` ; ZIP `753687046cbdc961bbd0d78103894ea00f959ba654b5f6b1bbdc103907a197c6`. Identité du binaire extrait vérifiée. Ces résultats remplacent ceux de la section précédente pour les nouvelles émissions Windows.

Le délai de confirmation de `certutil` est de 180 secondes à l’ajout et au retrait. Pour chaque nouvelle autorité, le moteur émet une liste de révocation (CRL) signée valable 366 jours pour un certificat serveur de 365 jours. Vérification OpenSSL de la chaîne avec CRL, destruction de la clé d’émission et transmission de la liste publique par le marqueur protégé. Pas de service de révocation en ligne : la liste est figée à l’émission. En cas de compromission, retirer la confiance et renouveler le couple autorité/certificat. Les autorités antérieures sans CRL sont préservées ; il faut retirer leur confiance, renouveler explicitement puis réimporter pour bénéficier de cette compatibilité.

- Installation neuve : service, interface, DNS direct et système opérationnels. Signature de la liste contrôlée séparément et dossier d’émission absent.
- Pilote `trust_user` en session limitée, confirmation Windows différée à chaque opération : 39 secondes mesurées à l’import et au retrait après démarrage de la tâche. Certificat et CRL présents puis absents des magasins utilisateur, aucune racine correspondante dans le magasin machine.
- Curl Schannel livré, sans `--cacert`, sans `--ssl-revoke-best-effort` ni désactivation des contrôles : HTTP/2 200 et réponse 127.0.0.53. Nouvelle requête en tâche limitée : même adresse. Ni le déclenchement via l’interface ni les autres clients TLS n’ont été qualifiés.
- Désinstallation silencieuse en une tentative : après 106 secondes, moteur, service et marqueurs absents, adresses DNS restaurées. Tests locaux : 143 Rust réussis, un ignoré ; 11 contrôles PowerShell et 28 tests JavaScript réussis.

## Critères avant publication

1. Sur chaque OS, relever les DNS initiaux. Tester une installation neuve puis une migration depuis 0.8.18. Confirmer que l’interface pilote le service, que les préférences sont conservées et que les résolutions fonctionnent après pause, reprise et redémarrage.
2. Sur macOS, utiliser les versions signées. Vérifier la création du compte, le démarrage et le rechargement d’Unbound, puis la résolution DoH avec le certificat existant.
3. Sous Windows, compiler et exécuter l’installateur NSIS. Vérifier les droits du marqueur ProgramData, l’import facultatif de l’autorité DoH locale et la réparation de l’installation.
4. Sous Linux, tester DEB et RPM avec systemd, y compris les permissions de l’interface après mise à jour et la reconnexion au service.
5. Pour chaque installation, tester la désactivation et la désinstallation. Comparer les DNS restaurés aux valeurs initiales et vérifier que le retrait du service est interrompu si la restauration échoue.
