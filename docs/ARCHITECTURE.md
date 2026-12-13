# Architecture

L’interface possède une session du contrôleur local. Le contrôleur prépare la
configuration, vérifie la racine, gère les préférences et lance Unbound avec une
garde séparée. La garde surveille la progression, l’identité des processus et
les conditions de validité. Fermer la session arrête les composants DNS.

Unbound reçoit les requêtes du DNS système. Le serveur DoH interne est conservé
pour la compatibilité avec les installations antérieures ; sa configuration est
masquée dans l’interface. Ces chemins partagent la même politique de filtrage.
Les autorités DNS sont contactées directement.
Une racine vérifiée encore valide peut être réutilisée ; son expiration n’est
pas ignorée pour assurer artificiellement la disponibilité.

Les politiques RPZ séparent noms protégés et autorisations personnelles,
blocages personnels, exceptions de listes et blocages de listes. Un changement
effectif de politique invalide le cache et les requêtes en vol. Voir
`prototypes/korben-dns-desktop/FILTERING.md` pour les priorités et les limites
du sous-ensemble Adblock DNS.

La reprise compare les horloges incluant et excluant la suspension. macOS ajoute
sa notification de réveil. Les changements d’interfaces et événements regroupés
provoquent une recréation du moteur avec les préférences conservées. La pause
et la fermeture restent prioritaires. Un contrôleur bloqué alors que sa garde
continue de tourner n’obtient pas la grâce réservée à une suspension collective.

L’IPC est local, avec contrôle d’identité et authentification adaptée au système.
Les outils privilégiés n’exposent pas un interpréteur de commandes libre à
l’interface. Le partage LAN est facultatif, utilise des règles d’accès et ne
doit pas constituer un résolveur ouvert sur Internet.

La CA DoH et ses clés sont générées pour chaque installation ; aucun secret
commun n’est livré. Les chemins utilisateur, états, certificats, journaux et
paramètres DNS ne sont pas des sources du projet et ne doivent pas être commités.
