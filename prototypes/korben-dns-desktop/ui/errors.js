import {relayStrings} from './relay.js';

// The shared macOS validation module returns French business errors. Keep them
// for French sessions and translate them for the desktop English fallback.
const messages = new Map([
 ['24 extensions privées au maximum.', 'You can create up to 24 private extensions.'],
 ['256 enregistrements privés au maximum.', 'You can save up to 256 private records.'],
 ['Le diagnostic conserve au maximum cinq minutes d’activité.', 'Activity capture is limited to five minutes.'],
 ['Choisissez une extension privée distincte des extensions publiques et des noms réservés comme .local.', 'Choose a private extension that is not public or reserved, such as .local.'],
 ['Extension privée en double.', 'This extension already exists.'],
 ['Enregistrement privé en double.', 'This address is already saved for this name.'],
 ['Nom de service invalide : utilise nas, photos ou @ pour l’extension elle-même.', 'Enter a service name such as nas, photos, or @ for the extension itself.'],
 ['Adresse IP de service invalide.', 'Enter a valid IPv4 or IPv6 address.'],
 ['Indiquez le nom TLS du résolveur, par exemple dns.exemple.org.', 'Enter the resolver’s TLS hostname, such as dns.example.org.'],
 ['Le nom affiché fait de 1 à 40 caractères.', 'The display name must be 1 to 40 characters long.'],
 ['Indiquez de une à quatre adresses IP distinctes, sans localhost.', 'Enter 1 to 4 distinct IP addresses, without localhost.'],
 ['Indiquez un port DoT valide (853 par défaut).', 'Enter a valid DoT port (default 853).'],
 ['Pays du résolveur invalide.', 'Invalid resolver country code.'],
 ['Choisissez un résolveur chiffré avant de l’utiliser en permanence.', 'Choose an encrypted resolver before enabling immediate use.'],
 ['Certificats système introuvables : le secours chiffré ne pourrait pas vérifier le résolveur.', 'System CA certificates were not found: encrypted fallback cannot verify the resolver certificate.'],
 ['Magasin de certificats Windows absent de la configuration : le secours chiffré ne pourrait pas vérifier le résolveur.', 'Windows certificate store missing from configuration: encrypted fallback cannot verify the resolver certificate.'],
]);
export function localizeError(error, language) {
 const message = String(error);
 if(message==='The installation did not complete successfully')return language==='fr'?'L’opération sur le service a échoué. Si la réparation échoue aussi, relancez l’installeur de KORBEN DNS.':'The service operation failed. If repair also fails, run the KORBEN DNS installer again.';
 if(message==='The DNS service did not attach to this application')return language==='fr'?'Le service DNS n’a pas répondu à l’application. Réessayez ou ouvrez Aide pour le réparer.':message;
 if(message==='RESTORE_FAILED')return language==='fr'?'Restauration annulée ou interrompue. Vérifiez le service avant de réessayer.':'Restoration canceled or interrupted. Check the service before retrying.';
 if(message==='RESTORE_LOCAL_DNS')return language==='fr'?'Un DNS local reste configuré sur une interface active. Vérifiez les DNS de vos cartes réseau et du VPN. L’application reste ouverte.':'An active adapter still lists a local DNS server. Check your network and VPN DNS settings. The app will stay open.';
 if(message==='RESTORE_UNCONFIRMED')return language==='fr'?'Les DNS du réseau ne sont pas confirmés. Vérifiez la connexion et les réglages DNS. L’application reste ouverte.':'Network DNS settings could not be confirmed. Check your connection and DNS settings. The app will stay open.';
 if(message==='STATE_ENTRY_BLOCKED')return language==='fr'?'Le dossier de données du service est temporairement bloqué ou indisponible. Redémarrez l’ordinateur puis réessayez.':'The service data folder is temporarily locked or unavailable. Restart the computer and try again.';
 const relayError={
  RELAY_INVALID_CONFIGURATION:relayStrings.relayInvalid,
  RELAY_OFFICIAL_UNAVAILABLE:relayStrings.relayUnavailable,
  RELAY_BRIDGE_UNAVAILABLE:['Could not start HTTPS transport. Check the service and the relay settings.','Impossible de démarrer le transport HTTPS. Vérifiez le service et les réglages du relais.'],
 };
 if(Object.hasOwn(relayError,message)) return relayError[message][language==='fr'?1:0];
 if(message === 'FILTER_SETTINGS_SIZE') return language === 'fr' ? 'Les réglages sont trop volumineux. Retirez quelques listes, exceptions ou domaines privés.' : 'Settings are too large. Remove some lists, exceptions or private records.';
 const filters = {"FILTER_CACHE":["This list’s local copy is unreadable. It is not applied; update the list.", "La copie locale de cette liste est illisible. Elle n’est pas appliquée ; actualisez la liste."],"FILTER_RULE":["Use a domain, *.example.org or ||example.org^. Regex, other wildcards, URLs and modifiers are not supported.","Utilisez un domaine, *.exemple.org ou ||exemple.org^. Les regex, autres jokers, URL et modificateurs ne sont pas pris en charge."],"FILTER_DOMAIN":["Enter a valid domain without a URL or wildcard (up to 220 characters).","Indiquez un domaine valide, sans URL ni caractère générique (220 caractères maximum)."],"FILTER_URL":["Enter a direct HTTPS URL for a public file, without credentials or a custom port.","Indiquez l’URL HTTPS directe d’un fichier public, sans identifiant ni port personnalisé."],"FILTER_LIMIT":["Up to 8 lists, 512 personal blocks, 512 exceptions and 500,000 active rules in total.","8 listes, 512 blocages personnels et 512 exceptions au maximum ; 500 000 règles actives au total."],"FILTER_NAME":["Enter a list name of 1 to 100 characters.","Indiquez un nom de liste de 1 à 100 caractères."],"FILTER_DUPLICATE":["This list is already added.","Cette liste est déjà ajoutée."],"FILTER_TOTAL":["This source would exceed 500,000 rules. It is not applied.","Cette source ferait dépasser 500 000 règles. Elle n’est pas appliquée."],"FILTER_EMPTY":["No compatible DNS rules in this file.","Aucune règle DNS compatible dans ce fichier."],"FILTER_DOWNLOAD":["Download failed. Check the URL and your connection.","Le téléchargement a échoué. Vérifiez l’URL et votre connexion."],"FILTER_ADDRESS":["This address is not a public server allowed for list downloads.","Cette adresse n’est pas un serveur public autorisé pour les listes."],"FILTER_FORMAT":["The file must be a UTF-8 text list.","Le fichier doit être une liste de texte UTF-8."],"FILTER_BUSY":["A filtering operation is in progress.","Une opération de filtrage est en cours."]};
 if(filters[message]) return filters[message][language === 'fr' ? 1 : 0];
 if(language === 'fr') return message;
 if(messages.has(message)) return messages.get(message);
 const publicExtension = message.match(/^(\.[a-z0-9-]+) est une extension publique et ne peut pas être remplacée ici\.$/);
 return publicExtension ? `${publicExtension[1]} is a public extension and cannot be replaced here.` : message;
}
