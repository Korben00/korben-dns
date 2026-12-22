import {normalizeSuffix, normalizeHost, canonicalIP, duplicateRecord, validHost, validSuffix} from './domain.js';
import {localizeError} from './errors.js';
import {ADGUARD_DNS,filterStrings,renderFilters,normalizeFilterDomain,validFilterDomain,normalizeFilterURL,normalizeBlockRule} from './filtering.js';
import {relayStrings,relayDraft,relaySelection,sameRelay,replaceRelay,activeRelay} from './relay.js';
import {fallbackStrings,presetTitle,sameUpstream,fallbackSelectionValue,customDraftFrom,validateCustomUpstream,replaceFallback,activeFallback,fallbackNotice} from './fallback.js';
import {homeStrings,renderHome,connectionReport,powerConfirmed,testContext,canRestore} from './home.js';
const invoke=(name,args={})=>window.__TAURI__.core.invoke(name,args);
const dictionary={
 deniedProbes:['Last export: Windows denied direct DNS access to authoritative servers on port 53 (10013). Check network rules. This does not establish why the engine failed.','Dernier export : Windows a refusé des requêtes DNS directes vers les serveurs faisant autorité sur le port 53 (10013). Vérifiez les règles réseau. Ce refus ne prouve pas la cause d’un échec du moteur.'],
 lastPortBusy:['Last startup failure: local DNS port 53 was already in use.','Dernier échec de démarrage : le port DNS local 53 était déjà occupé.'],
 authorityUnreachableHint:['DNS authorities are not responding on this network. Check your connection or VPN.','Les autorités DNS ne répondent pas sur ce réseau. Vérifiez votre connexion ou votre VPN.'],
 checking:['Checking DNS resolution…','Vérification de la résolution…'],checkingPublicHint:['The local engine is running. Checking access to DNS authorities…','Le moteur local est actif. Vérification de l’accès aux autorités DNS…'],
 offline:['Waiting for the network','En attente du réseau'],offlineHint:['The network is unavailable. Local DNS remains active.','Le réseau n’est pas disponible. Le DNS local reste actif.'],
 partial:['Check partially completed','Vérification partielle'],partialHint:['One check did not complete. Retrying automatically.','Un contrôle n’a pas abouti. Nouvelle tentative automatique.'],checkingHint:['The check is temporarily unavailable. Retrying automatically.','Le contrôle est momentanément indisponible. Nouvelle vérification automatique.'],degraded:['DNS resolution disrupted','Résolution perturbée'],degradedHint:['DNS lookups are failing. Checking automatically…','Les recherches DNS échouent. Vérification automatique en cours…'],
 loginWindow:['Show the window at login','Afficher la fenêtre à la connexion'],loginWindowHelp:['Off: at login, the app starts in the notification area. On Linux, the window still opens when no tray icon can be shown.','Désactivé : à la connexion, l’app démarre dans la zone de notification. Sous Linux, la fenêtre s’ouvre quand même si aucune icône ne peut s’afficher.'],startupDNS:['Enable DNS when the app opens','Activer le DNS à l’ouverture'],startupDNSHelp:['Applies at the next automatic or manual launch. When off, the app opens paused using your network DNS.','S’applique à la prochaine ouverture, automatique ou manuelle. Désactivé : l’app s’ouvre en pause avec les DNS du réseau.'],
 unavailable:['Service unavailable','Service indisponible'],recover:['Try again, or open Help to repair the local service.','Réessayez ou ouvrez Aide pour réparer le service local.'],
 title:['Your DNS. Your rules.','Votre DNS. Vos règles.'],settings:['Settings','Réglages'],general:['General','Général'],domains:['Private domains','Domaines privés'],activity:['Activity','Activité'],doh:['DNS over HTTPS','DNS via HTTPS'],help:['Help & About','Aide et à propos'],back:['Back','Retour'],enable:['Enable DNS','Activer le DNS'],disable:['Disable DNS','Désactiver le DNS'],starting:['Enabling DNS…','Activation du DNS…'],stopping:['Disabling DNS…','Désactivation du DNS…'],on:['DNS enabled','DNS activé'],off:['DNS disabled','DNS désactivé'],ready:['Your personal resolver is ready.','Votre résolveur personnel est prêt.'],paused:['System DNS stays on localhost while stopped. Enable DNS to resolve names.','Le DNS du système reste sur localhost à l’arrêt. Activez le DNS pour résoudre les noms.'],pending:['Please wait while your local service starts.','Patientez pendant le démarrage du service local.'],local:['Local DNS addresses','Adresses DNS locales'],share:['Share on the local network','Partager sur le réseau local'],lanHelp:['Only devices on your private local subnet can use it.','Seuls les appareils de votre sous-réseau privé peuvent l’utiliser.'],lanSetup:['Set these DNS addresses on your other devices:','Renseignez ces adresses DNS sur vos autres appareils :'],noLan:['No compatible private network is connected.','Aucun réseau privé compatible n’est connecté.'],test:['Test connection','Tester la connexion'],quit:['Quit','Quitter'],copy:['Copy','Copier'],copied:['Copied','Copié'],cancel:['Cancel','Annuler'],save:['Save','Enregistrer'],add:['Add','Ajouter'],remove:['Remove','Supprimer'],done:['Done','Terminé'],failed:['The action failed.','L’action a échoué.'],connectionSection:['Connection','Connexion'],generalIntro:['Simple, local, and ready when you need it.','Simple, local, et prêt quand vous en avez besoin.'],boot:['Start at login','Ouvrir à la connexion'],bootHelp:['Open the tray app at login. The resolver runs only while the app is open.','Ouvre l’app à la connexion. Le résolveur fonctionne uniquement tant que l’app est ouverte.'],manage:['Use for system DNS','Utiliser pour le DNS du système'],manageHelp:['Disabling or quitting KORBEN DNS automatically restores your previous network DNS settings.','Désactiver ou quitter KORBEN DNS rétablit automatiquement les réglages DNS précédents du réseau.'],privacy:['Your resolver, on your computer','Votre résolveur, sur votre ordinateur'],privacyHelp:['Unbound queries DNS authorities directly. There is no Cloudflare, Google or other intermediary resolver. The local root is verified with DNSSEC and ZONEMD.','Unbound interroge directement les autorités DNS. Aucun résolveur intermédiaire Cloudflare, Google ou autre. La racine locale est vérifiée avec DNSSEC et ZONEMD.'],domainsIntro:['Give your own services memorable names.','Donnez des noms faciles à retenir à vos services.'],newZone:['New extension','Nouvelle extension'],newRecord:['Add a service','Ajouter un service'],extension:['Private extension','Extension privée'],zoneHint:['Choose a unique extension. Public extensions and reserved names such as .local are unavailable.','Choisissez une extension originale. Les extensions publiques et les noms réservés comme .local sont indisponibles.'],noneZones:['Your private names start here','Vos noms privés commencent ici'],noneZonesHint:['Create an extension, then add a name and an IP address.','Créez une extension, puis ajoutez un nom et une adresse IP.'],privateNote:['Private names stay local. Enable local sharing to use them on other devices. They do not create HTTPS certificates for your services.','Les noms privés restent locaux. Activez le partage local pour les utiliser sur vos autres appareils. Ils ne créent pas de certificat HTTPS pour vos services.'],host:['Service name','Nom du service'],ip:['IP address','Adresse IP'],hostHint:['A name such as nas, photos, or @ for the extension itself.','Un nom comme nas, photos, ou @ pour l’extension elle-même.'],duplicate:['This address is already saved for this name.','Cette adresse est déjà enregistrée pour ce nom.'],duplicateZone:['This extension already exists.','Cette extension existe déjà.'],invalidZone:['Use letters, digits and hyphens.','Utilisez des lettres, des chiffres et des tirets.'],invalidIP:['Enter a valid IPv4 or IPv6 address.','Saisissez une adresse IPv4 ou IPv6 valide.'],invalidHost:['Enter a valid service name.','Saisissez un nom de service valide.'],deleteZone:['Remove this extension and all its services?','Supprimer cette extension et tous ses services ?'],activityIntro:['A temporary view to check your DNS setup.','Un aperçu temporaire pour vérifier votre configuration DNS.'],recording:['Capture DNS activity','Observer l’activité DNS'],recordingHint:['Off by default. Up to 200 answers in memory, erased after five minutes. Nothing is written to disk.','Désactivé par défaut. Jusqu’à 200 réponses en mémoire, effacées après cinq minutes. Rien n’est écrit sur disque.'],activityEmpty:['No recent answers','Aucune réponse récente'],activityEmptyHint:['Enable capture, then open a website to see its DNS requests.','Activez l’observation, puis ouvrez un site pour voir ses requêtes DNS.'],filter:['Filter domains','Filtrer les domaines'],clear:['Clear','Effacer'],time:['Time','Heure'],domain:['Domain','Domaine'],answer:['Answer','Réponse'],elapsed:['Time','Durée'],cache:['Cache / local','Cache / local'],recursive:['Recursive','Récursif'],dohIntro:['Optional encrypted connection between compatible apps and your local resolver.','Une connexion chiffrée facultative entre les applications compatibles et votre résolveur local.'],dohOptional:['System DNS works without a certificate.','Le DNS du système fonctionne sans certificat.'],dohWhy:['DoH uses HTTPS, so a certificate is required even for 127.0.0.1. This app creates a local authority restricted to loopback addresses.','Le DoH utilise HTTPS : un certificat est donc nécessaire, même pour 127.0.0.1. L’app crée une autorité locale limitée aux adresses de boucle locale.'],authorize:['Authorize local DoH…','Autoriser le DoH local…'],trusted:['Local certificate authorized','Certificat local autorisé'],revoke:['Revoke certificate','Retirer l’autorisation'],restart:['Quit Firefox completely, then reopen it.','Quittez complètement Firefox, puis rouvrez-le.'],restartWhy:['Browsers can cache certificate trust. Closing only a tab or a window may not be enough.','Les navigateurs peuvent garder la confiance des certificats en mémoire. Fermer seulement un onglet ou une fenêtre peut ne pas suffire.'],urlInstruction:['In your browser’s DNS over HTTPS settings, choose a custom provider and paste the full URL:','Dans les réglages DNS via HTTPS du navigateur, choisissez un fournisseur personnalisé et collez l’URL complète :'],dohTest:['Test local DoH','Tester le DoH local'],dohGood:['Local DoH confirmed: TLS verified against the app’s own authority, HTTP/2, DNS response. This does not test your browser’s certificate store.','DoH local confirmé : TLS vérifié avec l’autorité de l’app fournie explicitement, HTTP/2, réponse DNS. Ce test ne vérifie pas le magasin de certificats du navigateur.'],dohLimit:['This secures the connection from your app to this computer. DNS queries to authoritative servers are not universally encrypted.','Cela sécurise la connexion entre votre application et cet ordinateur. Les requêtes vers les serveurs faisant autorité ne sont pas universellement chiffrées.'],privateFirefox:['Private domains in Firefox','Domaines privés dans Firefox'],privateFirefoxHelp:['Firefox can refuse private IP addresses in DoH answers. Use system DNS for your private names, or set network.trr.allow-rfc1918 to true in about:config for your local DoH provider.','Firefox peut refuser les adresses IP privées dans les réponses DoH. Utilisez le DNS du système pour vos noms privés, ou passez network.trr.allow-rfc1918 à true dans about:config pour votre fournisseur DoH local.'],helpIntro:['Keep the useful information within reach.','Les informations utiles, à portée de main.'],version:['Version','Version'],service:['Service','Service'],installed:['Installed','Installé'],notInstalled:['Not installed','Non installé'],root:['Local root','Racine locale'],verified:['Verified','Vérifiée'],remoteRoot:['Unavailable · direct recursion to the root servers','Indisponible · récursion directe vers les serveurs racine'],sharingError:['The firewall refused local sharing. DNS keeps working on this computer.','Le pare-feu a refusé le partage local. Le DNS continue de fonctionner sur cet ordinateur.'],waiting:['Waiting for service','En attente du service'],export:['Save diagnostic…','Enregistrer un diagnostic…'],exportHelp:['Local file with service status, counters and fixed probes. Excludes activity, interface names and your DNS server addresses.','Fichier local avec état du service, compteurs et sondes fixes. Sans activité, noms d’interfaces ni adresses de vos serveurs DNS.'],repair:['Repair the service…','Réparer le service…'],repairHelp:['Use only if the service is unavailable or outdated. Your settings are kept.','À utiliser si le service est indisponible ou ancien. Vos réglages sont conservés.'],repairConfirm:['Reinstall the DNS service?','Réinstaller le service DNS ?'],uninstall:['Remove DNS service…','Retirer le service DNS…'],uninstallHelp:['Restores the previous network DNS settings and removes the service and its settings.','Rétablit les anciens DNS du réseau et supprime le service et ses réglages.'],uninstallConfirm:['Remove the DNS service from this computer?','Retirer le service DNS de cet ordinateur ?'],saved:['Diagnostic saved.','Diagnostic enregistré.'],enableFirst:['Enable DNS first.','Activez d’abord le DNS.'],timeout:['The service is taking longer than expected. Check Help for its status.','Le service prend plus de temps que prévu. Consultez son état dans Aide.'],linuxTray:['On Linux, use the tray menu to open the app. Some desktops need a tray extension; without one, the window opens at login.','Sur Linux, le menu de l’icône ouvre l’app. Certains bureaux nécessitent une extension de zone de notification ; sans elle, la fenêtre s’ouvre à la connexion.'],errorDetail:['Details','Détails'],tryAgain:['Try again','Réessayer'],deadLocal:['DNS unavailable','DNS indisponible'],deadLocalHint:['KORBEN DNS is not answering and this computer still sends its DNS queries to it. Enable or repair DNS, or change network DNS settings manually.','KORBEN DNS ne répond plus et cet ordinateur lui envoie encore ses requêtes DNS. Réactivez ou réparez le DNS, ou modifiez manuellement les réglages DNS du réseau.'],restoreNetwork:['Restore network DNS','Rétablir les DNS du réseau'],restoreConfirm:['Disable KORBEN DNS and restore the previous network DNS settings?','Désactiver KORBEN DNS et rétablir les réglages DNS précédents du réseau ?'],clockWrong:['Clock incorrect · DNS unavailable','Horloge incorrecte · DNS indisponible'],clockHint:['The system clock is wrong, so DNSSEC rejects every answer. DNS stays unavailable until the time is corrected; the network DNS settings are not changed.','L’horloge du système est fausse : DNSSEC rejette toutes les réponses. Le DNS reste indisponible jusqu’à correction de l’heure ; les réglages DNS du réseau ne sont pas modifiés.']
 ,authorityRefused:['Direct DNS access refused','Accès DNS refusé'],authorityUnreachable:['DNS authorities unreachable','Autorités DNS inaccessibles'],authorityRefusedHint:['Direct DNS queries are refused on this network. Check your VPN or connection.','Les requêtes DNS directes sont refusées sur ce réseau. Vérifiez votre VPN ou votre connexion.'],
 support:['Support','Soutenir'],supportIntro:['An independent, free, ad-free project.','Un projet indépendant, gratuit et sans publicité.'],
 supportBody:['KORBEN DNS is independently developed and maintained, with no account, no tracking, and no mandatory subscription. If the app is useful to you every day, you can support its development and Korben’s projects on Patreon.','KORBEN DNS est développé et maintenu de manière indépendante, sans compte, sans pisteurs et sans abonnement obligatoire. Si l’application vous est utile au quotidien, vous pouvez soutenir son développement et les projets Korben sur Patreon.'],
 supportButton:['Support on Patreon','Soutenir sur Patreon'],visitSite:['Visit korben.info','Visiter korben.info'],copyLink:['Copy link','Copier le lien'],
 supportNote:['Every contribution helps fund code-signing certificates, test infrastructure, cross-platform maintenance, and upcoming improvements.','Chaque contribution aide à financer les certificats de signature, les serveurs de test, la maintenance multiplateforme et les prochaines évolutions.'],
 supportTransparency:['Transparency','Transparence'],
 supportFreeTitle:['Free and complete','Gratuit et complet'],
 supportFreeDetail:['Every feature is included with no restrictions or account.','Toutes les fonctionnalités sont incluses sans restriction ni compte.'],
 supportOfficialLink:['Patreon','Patreon'],
 supportSiteLink:['Website','Site web'],
 localIPv4:['Local IPv4 DNS','DNS local IPv4'],
 localIPv6:['Local IPv6 DNS','DNS local IPv6'],
 startupSection:['Startup','Démarrage'],
 repairSystemDNS:['Use KORBEN DNS for this computer','Utiliser KORBEN DNS pour cet ordinateur'],
 otherDnsWarning:['This computer is currently using another DNS server. Reapply KORBEN DNS below, or check your VPN.','Cet ordinateur utilise actuellement un autre serveur DNS. Réappliquez KORBEN DNS ci-dessous ou vérifiez votre VPN.'],
 vpnChainedInfo:['{vpn} manages system DNS and forwards your queries through KORBEN DNS.','{vpn} gère le DNS système et relaie bien vos requêtes vers KORBEN DNS.'],
 netbirdTip:['NetBird writes /etc/resolv.conf directly. To chain it with KORBEN DNS after activation: netbird down && cp /run/NetworkManager/resolv.conf /etc/resolv.conf && netbird up','NetBird écrit directement /etc/resolv.conf. Pour qu’il relaie vers KORBEN DNS après activation : netbird down && cp /run/NetworkManager/resolv.conf /etc/resolv.conf && netbird up'],
 activityTestTitle:['Test connection','Tester la connexion'],
 activityTestIntro:['Check the local resolver and system DNS route for any domain.','Vérifiez le moteur local et le chemin de résolution système pour le domaine de votre choix.'],
 activityTestPlaceholder:['Domain to test (e.g. korben.info)','Domaine à tester (ex. korben.info)'],
 activityTestButton:['Test','Tester'],
 activityTestDetails:['Test details','Détails du test'],
 activityTestAddresses:['Addresses','Adresses'],
 activityFlushRetry:['Flush cache & retry','Vider le cache et réessayer'],
 activityCacheFlushed:['Cache cleared for {domain}.','Cache vidé pour {domain}.'],
 activityFilterAll:['All','Tout'],
 activityFilterBlocked:['Blocked','Bloqués'],
 activityFilterFailed:['Failed','Échecs'],
 activityRowBlock:['Block','Bloquer'],
 activityRowAllow:['Always allow','Toujours autoriser'],
 activityRowCache:['↻ Cache','↻ Cache'],
 activityRowTest:['Test','Tester'],
 activityViaCname:['via CNAME','via CNAME'],
 dnssecAllow15:['Allow without DNSSEC (15 min)','Autoriser sans DNSSEC (15 min)'],
 dnssecAllow60:['Allow without DNSSEC (1 h)','Autoriser sans DNSSEC (1 h)'],
 dnssecConfirmTitle:['Temporarily disable DNSSEC validation?','Désactiver temporairement DNSSEC ?'],
 dnssecConfirmBody:['DNSSEC protects against forged answers. This exception for {domain} will expire automatically after {min} minutes and is never saved across restarts.','DNSSEC protège contre les réponses falsifiées. Cette exception pour {domain} expirera automatiquement après {min} minutes et n’est jamais enregistrée au redémarrage.'],
 dnssecConfirmAction:['Allow temporarily','Autoriser temporairement'],
 dnssecActiveTitle:['Temporary DNSSEC exceptions','Exceptions DNSSEC actives'],
 dnssecRevoke:['Revoke','Révoquer'],
 dnssecLeft:['{min} min left','{min} min restantes'],
 rebindingTitle:['Anti-rebinding exceptions','Exceptions anti-rebinding'],
 rebindingHelp:['By default, KORBEN DNS blocks public domains returning private local IP addresses (192.168.x.x, 10.x.x.x). Add trusted domains (Plex, NAS, VPN) allowed to return private IPs. Bare extensions (.com, .fr) are refused.','Par défaut, KORBEN DNS bloque les domaines publics renvoyant une adresse IP locale (192.168.x.x, 10.x.x.x). Ajoutez ici les domaines de confiance (Plex, NAS, VPN) autorisés à répondre en IP privée. Les extensions entières (.com, .fr) sont refusées.'],
 rebindingPlaceholder:['e.g. plex.direct or nas.example.org','ex. plex.direct ou nas.mon-domaine.fr'],
 rebindingEmpty:['No anti-rebinding exception configured.','Aucune exception anti-rebinding configurée.'],
 forwardingTitle:['Domain forwarding (conditional)','Redirection par domaine (transfert conditionnel)'],
 forwardingHelp:['Send a specific domain (router, NAS, company intranet) to a chosen local or VPN DNS server. Bound to the network where it was created; never falls back to public DNS.','Envoyez un domaine précis (box, NAS, intranet d’entreprise) vers un serveur DNS local ou VPN. Lié au réseau d’origine ; sans repli public.'],
 forwardingWarn:['Forwarded domains go to the chosen DNS server and are not validated with DNSSEC.','Les domaines redirigés partent vers le serveur indiqué et ne sont plus validés par DNSSEC.'],
 forwardingDomainPlaceholder:['Domain (e.g. intra.example.org or lan)','Domaine (ex. intra.boite.fr ou lan)'],
 forwardingServersPlaceholder:['DNS server IP (e.g. 192.168.1.1)','IP du serveur DNS (ex. 192.168.1.1)'],
 forwardingActiveNet:['Active on this network','Actif sur ce réseau'],
 forwardingOtherNet:['Standby (other network)','En veille (autre réseau)'],
 forwardingAnyNet:['All networks','Tous les réseaux'],
 forwardingEmpty:['No domain forwarding configured.','Aucune redirection par domaine configurée.'],
 forwardingInvalid:['Enter a valid domain and one or more non-loopback IP addresses.','Indiquez un domaine valide et une ou plusieurs adresses IP (hors loopback).'],
 updatesSection:['Updates','Mises à jour'],
 updatesCheckNow:['Check now','Vérifier maintenant'],
 updatesChecking:['Checking…','Vérification…'],
 updatesUpToDate:['KORBEN DNS is up to date ({version}).','KORBEN DNS est à jour ({version}).'],
 updatesAvailable:['New version {version} available','Nouvelle version {version} disponible'],
 updatesVerified:['Signature verified','Signature vérifiée'],
 updatesDownload:['Open dns.korben.info ↗','Ouvrir dns.korben.info ↗'],
 updatesAuto:['Check automatically at launch','Vérifier automatiquement au lancement'],
 updatesAutoHelp:['Off by default. Fetches only a signed file on dns.korben.info, with no identifier or telemetry. The server sees your IP address.','Désactivé par défaut. Consulte uniquement un fichier signé sur dns.korben.info, sans identifiant ni télémétrie. Le serveur voit votre adresse IP.'],
 updatesFailed:['Could not verify updates right now.','Impossible de vérifier les mises à jour pour le moment.']
};
const PATREON_URL='https://www.patreon.com/Korben';
const KORBEN_SITE_URL='https://korben.info';
Object.assign(dictionary,filterStrings,relayStrings,fallbackStrings,homeStrings);
let filterDecision=null,filterTestName='',filterException='',filterBlockRule='';
let activityTestDomain='korben.info',activityTestResult=null,activityFilter='all';
let rebindingInput='',forwardDomain='',forwardServers='',forwardError='';
let updateInfo=null,updateChecking=false,updateError='',autoUpdateTriggered=false;
let lang=globalThis.navigator?.language?.startsWith('fr')?'fr':'en',page='home',snapshot={},pending=null,busy=false,filter='',testResult=null,error='',pollError='';
let polling=false,slowPoll=false,snapshotEpoch=0,lastMarkup='',lastPage='';
const $=s=>document.querySelector(s), t=k=>dictionary[k]?.[lang==='fr'?1:0]??k;
const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const prefs=()=>snapshot.preferences??{enabled:true,share_lan:false,manage_system_dns:true,activity_until:0,zones:[]};
const running=()=>snapshot.status?.running===true;
let relayEditor=null,relayError='';
let fallbackCustomOpen=false,fallbackDraft=null,fallbackError='';
const fallbackPresets=()=>Array.isArray(snapshot.fallback_presets)?snapshot.fallback_presets:[];
const fallbackCustomForm=()=>fallbackDraft??customDraftFrom(prefs().encrypted_fallback,fallbackPresets());
const fallbackLabel=()=>activeFallback(snapshot.status);
function fallbackSettings(){
 if(prefs().relay){
  return section(t('fallbackSection'),`<div class="content"><p class="caption">${esc(t('fallbackPausedByRelay'))}</p></div>`);
 }
 const presets=fallbackPresets(),saved=prefs().encrypted_fallback??null,editable=canConfigure();
 const selected=fallbackCustomOpen?'custom':fallbackSelectionValue(saved,presets);
 const draft=fallbackCustomForm(),customChoice=validateCustomUpstream(draft);
 const activeName=fallbackLabel(),notice=fallbackNotice(snapshot.status,prefs(),t);
 const inUse=running()?snapshot.status?.network_dns_yielded===true?t('fallbackInUseNetwork'):activeName?t('fallbackInUseEncrypted').replace('{name}',activeName):relayLabel()??t('fallbackInUseDirect'):null;
 const option=(value,label)=>`<option value="${esc(value)}" ${selected===value?'selected':''}>${esc(label)}</option>`;
 return section(t('fallbackSection'),`<div class="content fallback-panel">
  <p class="caption">${esc(t('fallbackIntro'))}</p>
  <label class="field">${esc(t('fallbackMode'))}<select id="fallback-mode" ${editable&&presets.length?'':'disabled'}>
   ${option('none',t('fallbackNone'))}${presets.map(p=>option(p.tls_name,presetTitle(p,t))).join('')}${option('custom',t('fallbackCustom'))}
  </select></label>
 </div>
 ${saved&&selected!=='custom'?row(t('fallbackAlways'),t('fallbackAlwaysHelp'),toggle('fallback-always',prefs().encrypted_fallback_always===true,t('fallbackAlways'),!editable)):''}
 <div class="content fallback-details">
  <p class="caption">${esc(saved?t('fallbackPrivacyChosen').replace('{name}',saved.label):t('fallbackPrivacyNone'))}</p>
  ${inUse?`<p class="caption">${esc(t('fallbackInUse'))} : <strong>${esc(inUse)}</strong></p>`:''}
  ${notice?`<p class="${notice.tone==='warning'?'notice warning':'caption'}">${esc(notice.text)}</p>`:''}
  ${saved?.client_subnet?`<p class="notice warning">${esc(t('fallbackClientSubnet').replace('{name}',saved.label))}</p>`:''}
  <p class="caption">${esc(t('fallbackSingleServerNote'))}</p>
  ${selected==='custom'?`<form class="fallback-custom-form" id="fallback-custom-form" novalidate>
   <label class="field">${esc(t('fallbackCustomLabel'))}<input id="fallback-label" value="${esc(draft.label)}" maxlength="40" autocomplete="off" spellcheck="false" ${editable?'':'disabled'}></label>
   <label class="field">${esc(t('fallbackCustomHost'))}<input id="fallback-host" value="${esc(draft.tls_name)}" placeholder="dns.example.org" maxlength="253" autocomplete="off" spellcheck="false" ${editable?'':'disabled'}></label>
   <label class="field">${esc(t('fallbackCustomAddresses'))}<input id="fallback-addresses" value="${esc(draft.addresses)}" placeholder="9.9.9.10, 149.112.112.10" maxlength="220" autocomplete="off" spellcheck="false" ${editable?'':'disabled'}></label>
   <label class="field">${esc(t('fallbackCustomPort'))}<input id="fallback-port" inputmode="numeric" value="${esc(draft.port)}" placeholder="853" maxlength="5" autocomplete="off" ${editable?'':'disabled'}></label>
   <p class="caption">${esc(t('fallbackCustomCertNote'))}</p>
   <p class="caption" id="fallback-hint" role="status">${(draft.tls_name||draft.addresses)&&!customChoice.valid?esc(t('fallbackCustomInvalid')):''}</p>
   <div class="inline-actions"><button class="primary" id="fallback-custom-save" type="submit" ${editable&&customChoice.valid&&!sameUpstream(customChoice.value,saved)?'':'disabled'}>${esc(t('fallbackCustomApply'))}</button>
   ${fallbackCustomOpen?`<button id="fallback-custom-cancel" type="button" class="subtle" ${busy?'disabled':''}>${esc(t('cancel'))}</button>`:''}</div>
  </form>`:''}
  ${fallbackError?`<p class="error" id="fallback-error" role="alert">${esc(fallbackError)}</p>`:''}
 </div>`);
}
function editFallbackField(field,value){
 fallbackDraft={...fallbackCustomForm(),[field]:value};fallbackError='';
 const choice=validateCustomUpstream(fallbackDraft);
 const saveBtn=$('#fallback-custom-save');
 if(saveBtn)saveBtn.disabled=!canConfigure()||!choice.valid||sameUpstream(choice.value,prefs().encrypted_fallback);
 const hint=$('#fallback-hint');
 if(hint)hint.textContent=(fallbackDraft.tls_name||fallbackDraft.addresses)&&!choice.valid?t('fallbackCustomInvalid'):'';
 $('#fallback-error')?.remove();
}
async function selectFallbackMode(mode){
 fallbackError='';
 if(mode==='custom'){
  fallbackCustomOpen=true;
  fallbackDraft=customDraftFrom(prefs().encrypted_fallback,fallbackPresets());
  render();
  return;
 }
 fallbackCustomOpen=false;fallbackDraft=null;
 const upstream=mode==='none'?null:fallbackPresets().find(p=>p.tls_name===mode)??null;
 if(mode!=='none'&&!upstream)return;
 const always=upstream?prefs().encrypted_fallback_always===true:false;
 try{
  await savePrefs(replaceFallback(prefs(),upstream,always),true);
 }catch(e){fallbackError=localizeError(e,lang);}
 render();
}
async function saveCustomFallback(){
 const choice=validateCustomUpstream(fallbackCustomForm());
 if(!canConfigure()||!choice.valid)return;
 fallbackError='';
 try{
  await savePrefs(replaceFallback(prefs(),choice.value,prefs().encrypted_fallback_always===true),true);
  fallbackCustomOpen=false;fallbackDraft=null;
 }catch(e){fallbackError=localizeError(e,lang);}
 render();
}
async function toggleFallbackAlways(){
 const saved=prefs().encrypted_fallback;
 if(!canConfigure()||!saved)return;
 fallbackError='';
 try{
  await savePrefs(replaceFallback(prefs(),saved,prefs().encrypted_fallback_always!==true),true);
 }catch(e){fallbackError=localizeError(e,lang);}
 render();
}
const relayForm=()=>relayEditor??relayDraft(prefs().relay);
const relaySupported=()=>typeof snapshot.relay_official_available==='boolean';
const verifiedPreferences=()=>!slowPoll&&!pollError&&snapshot.installed===true&&snapshot.owner_matches!==false&&typeof snapshot.preferences?.enabled==='boolean'&&!['unavailable','starting','recovering'].includes(snapshot.status?.phase);
const canConfigure=()=>!busy&&!pending&&verifiedPreferences();
const relayEditable=()=>canConfigure()&&relaySupported();
const relayLabel=()=>activeRelay(snapshot.status,t);
function relayCanSave(selection=relaySelection(relayForm(),snapshot.relay_official_available)){
 return relayEditable()&&selection.valid&&!sameRelay(selection.value,prefs().relay);
}
function relaySettings(){
 if(snapshot.relay_official_available!==true&&!prefs().relay&&!relayLabel())return '';
 const draft=relayForm(),choice=relaySelection(draft,snapshot.relay_official_available),editable=relayEditable(),label=relayLabel();
 const option=(value,key,disabled=false)=>`<option value="${value}" ${draft.mode===value?'selected':''} ${disabled?'disabled':''}>${esc(t(key))}</option>`;
 return section(t('relaySection'),`<form class="content relay-form" id="relay-form" novalidate>
  <label class="field">${esc(t('relayMode'))}<select id="relay-mode" ${editable?'':'disabled'}>
   ${option('direct','relayDirect')}${option('official','relayOfficial',snapshot.relay_official_available!==true)}${option('custom','relayCustom')}
  </select></label>
  ${!relaySupported()?`<p class="caption">${esc(t('relayUpgrade'))}</p>`:snapshot.relay_official_available!==true?`<p class="caption">${esc(t('relayUnavailable'))}</p>`:''}
  ${draft.mode==='custom'?`<label class="field">${esc(t('relayURL'))}<input id="relay-url" inputmode="url" value="${esc(draft.url)}" placeholder="https://relais.example" maxlength="350" autocomplete="off" spellcheck="false" ${editable?'':'disabled'}></label>
   <label class="field">${esc(t('relayIP'))}<input id="relay-ip" value="${esc(draft.bootstrap_ip)}" maxlength="64" autocomplete="off" spellcheck="false" aria-describedby="relay-ip-help" ${editable?'':'disabled'}></label>
   <p class="caption" id="relay-ip-help">${esc(t('relayIPHelp'))}</p><p class="caption" id="relay-hint" role="status">${draft.url&&!choice.valid?esc(t('relayInvalid')):''}</p>`:''}
  ${draft.mode!=='direct'||prefs().relay?`<p class="caption">${esc(t('relayHelp'))}</p>`:''}
  ${label?`<p class="caption">${esc(t('relayInUse'))} : <strong>${esc(label)}</strong></p>`:''}
  <div class="inline-actions"><button class="primary" id="relay-save" type="submit" ${relayCanSave(choice)?'':'disabled'}>${esc(t('relayApply'))}</button>
  ${relayEditor?`<button id="relay-cancel" type="button" class="subtle" ${busy?'disabled':''}>${esc(t('cancel'))}</button>`:''}</div>
  ${relayError?`<p class="error" id="relay-error" role="alert">${esc(relayError)}</p>`:''}
 </form>`);
}
function editRelayField(field,value,redraw=false){
 relayEditor={...relayForm(),[field]:value};relayError='';
 if(redraw){render();return;}
 const choice=relaySelection(relayEditor,snapshot.relay_official_available);
 $('#relay-save').disabled=!relayCanSave(choice);
 $('#relay-hint').textContent=relayEditor.url&&!choice.valid?t('relayInvalid'):'';
 $('#relay-error')?.remove();
}
async function saveRelay(){
 const choice=relaySelection(relayForm(),snapshot.relay_official_available);
 if(!relayCanSave(choice))return;
 relayError='';
 try{
  await savePrefs(replaceRelay(prefs(),choice.value),true);
  relayEditor=null;
 }catch(e){relayError=localizeError(e,lang);}
 render();
}
const filterSettings=()=>({enabled:false,sources:[],allow:[],block:[],...prefs().filtering});
function filters(){return renderFilters({t,esc,settings:filterSettings(),view:{...snapshot.filtering,sources:(snapshot.filtering?.sources??[]).map(s=>({...s,errorCode:s.error,error:s.error?localizeError(s.error,lang):null}))},button,toggle,section,row,busy,installed:snapshot.installed,decision:filterDecision,testName:filterTestName,exception:filterException,blockRule:filterBlockRule,running:running()});}
async function editFilters(edit){const v=structuredClone(prefs());v.filtering=structuredClone(filterSettings());edit(v.filtering);filterDecision=null;return await savePrefs(v);}
async function allowFilterDomain(name){const n=normalizeFilterDomain(name);if(!validFilterDomain(n)||filterSettings().allow.includes(n))return;const draft=filterException;if(await editFilters(f=>f.allow.push(n))&&filterException===draft)filterException='';render();}
function updateBlockForm(){const rules=filterSettings().block,n=normalizeBlockRule(filterBlockRule),duplicate=rules.includes(n);$('#filter-block-add').disabled=!canConfigure()||!n||duplicate||rules.length>=512;$('#filter-block-hint').textContent=duplicate?t('duplicateRule'):rules.length>=512?t('ruleLimit'):filterBlockRule&&!n?t('ruleInvalid'):'';}
async function addPersonalBlock(){const n=normalizeBlockRule(filterBlockRule),draft=filterBlockRule;if(!canConfigure()||!n||filterSettings().block.includes(n)||filterSettings().block.length>=512)return;const result=await editFilters(f=>{f.block.push(n);f.enabled=true;});if(result&&filterBlockRule===draft)filterBlockRule='';render();}
document.addEventListener('submit',e=>{
 if(e.target.id==='filter-block-form'){e.preventDefault();addPersonalBlock();}
 if(e.target.id==='relay-form'){e.preventDefault();saveRelay();}
 if(e.target.id==='fallback-custom-form'){e.preventDefault();saveCustomFallback();}
 if(e.target.id==='activity-test-form'){e.preventDefault();runActivityTest();}
 if(e.target.id==='forward-form'){e.preventDefault();addForwardZone();}
 if(e.target.id==='rebinding-form'){e.preventDefault();addRebindingDomain();}
});
function addFilterList(){
 if(!snapshot.installed){toast(t('enableFirst'));return;}
 if(filterSettings().sources.length>=8)return;
 modal(t('addList'),`<label class="field">${esc(t('listName'))}<input id="list-name" maxlength="100" autocomplete="off"></label><label class="field">${esc(t('listURL'))}<input id="list-url" type="url" maxlength="2048" autocomplete="off" spellcheck="false" aria-describedby="form-hint"></label><p class="caption">${esc(t('listFormat'))}</p>`,t('add'),async()=>{
  const value=structuredClone(prefs());
  value.filtering=structuredClone(filterSettings());
  value.filtering.sources.push({name:$('#list-name').value.trim(),url:normalizeFilterURL($('#list-url').value),enabled:true});
  value.filtering.enabled=true;
  await savePrefs(value,true);
 },()=>{
  const input=$('#list-url').value.trim(),url=normalizeFilterURL(input);
  const duplicate=filterSettings().sources.some(source=>source.url===url);
  $('#form-hint').textContent=duplicate?t('duplicateList'):input&&!url?localizeError('FILTER_URL',lang):'';
  return !!url&&!duplicate&&!!$('#list-name').value.trim();
 });
}
const button=(id,label,cls='')=>`<button id="${id}" class="${cls}" ${busy?'disabled':''}>${esc(label)}</button>`;
const toggle=(id,checked,label,disabled=false)=>`<button id="${id}" class="switch" role="switch" aria-label="${esc(label)}" aria-checked="${checked}" ${(busy||disabled)?'disabled':''}></button>`;
const row=(title,description,control)=>`<div class="row"><div class="details"><strong>${esc(title)}</strong>${description?`<p>${esc(description)}</p>`:''}</div>${control}</div>`;
const section=(title,body)=>`<section class="section"><h3>${esc(title)}</h3><div class="card">${body}</div></section>`;
function home(){return renderHome({snapshot,pending,busy,editable:canConfigure(),slowPoll,pollError,error,testResult,updateInfo,lang,t,esc,toggle});}
function general(){
 const route=snapshot.network?.route;
 const vpnChained=running()&&route?.local_default===false&&route?.system_reaches_app===true;
 const vpnName=route?.netbird_override?'NetBird':route?.tailscale_override?'Tailscale':route?.wireguard_override?'WireGuard':'VPN';
 const routeNeedsRepair=running()&&canConfigure()&&prefs().manage_system_dns!==false&&snapshot.status?.network_dns_yielded!==true&&route?.local_default===false&&!vpnChained;
 const copyRow=(label,address)=>`<div class="row"><div class="details"><strong>${esc(label)}</strong><code>${esc(address)}</code></div><button class="subtle" data-copy="${esc(address)}">${esc(t('copy'))}</button></div>`;
 return section(t('connectionSection'),copyRow(t('localIPv4'),'127.0.0.1')+copyRow(t('localIPv6'),'::1')+(vpnChained?`<div class="content"><p class="notice">${esc(t('vpnChainedInfo').replace('{vpn}',vpnName))}</p></div>`:routeNeedsRepair?`<div class="content"><p class="notice warning">${esc(t('otherDnsWarning'))}</p>${route?.netbird_override?`<p class="caption">${esc(t('netbirdTip'))}</p>`:''}<div><button id="repair-system-dns" class="primary" ${busy?'disabled':''}>${esc(t('repairSystemDNS'))}</button></div></div>`:''))+
  relaySettings()+fallbackSettings()+
  section(t('startupSection'),row(t('boot'),t('bootHelp'),toggle('boot',!!snapshot.autostart,t('boot'),typeof snapshot.autostart!=='boolean'||!!pending))+row(t('loginWindow'),t('loginWindowHelp'),toggle('login-window',snapshot.window_at_login===true,t('loginWindow'),typeof snapshot.window_at_login!=='boolean'||!!pending))+row(t('startupDNS'),t('startupDNSHelp'),toggle('startup-dns',snapshot.startup_dns!==false,t('startupDNS'),typeof snapshot.startup_dns!=='boolean'||!!pending)))+
  section(t('share'),row(t('share'),t('lanHelp'),toggle('share',prefs().share_lan,t('share'),!canConfigure()))+(prefs().share_lan&&running()&&canConfigure()?`<div class="content"><span class="caption">${esc(t('lanSetup'))}</span><code>${esc((snapshot.lan??[]).map(v=>v.address).join(' · ')||t('noLan'))}</code></div>`:''))+
  `<div class="notice"><strong>${esc(t('privacy'))}</strong><p>${esc(prefs().relay||relayLabel()?t('relayHelp'):fallbackLabel()?t('fallbackActiveHint').replace('{name}',fallbackLabel()):t('privacyHelp'))}</p></div>${snapshot.platform==='linux'?`<p class="caption">${esc(t('linuxTray'))}</p>`:''}`;
}
function validForwardDomain(value){
 const d=String(value??'').trim().replace(/^\.+|\.+$/g,'').toLowerCase();
 if(!d||d==='dns-personnel.test'||d.endsWith('.dns-personnel.test'))return false;
 if(d.includes('.'))return validFilterDomain(d);
 return validSuffix(d);
}
function parseForwardServers(text){
 const parts=String(text??'').split(/[\s,;]+/).map(s=>s.trim()).filter(Boolean);
 if(!parts.length||parts.length>4)return null;
 const out=[];
 for(const p of parts){
  const ip=canonicalIP(p);
  if(!ip||ip==='0.0.0.0'||ip==='::'||ip==='::1'||ip.startsWith('127.'))return null;
  if(!out.includes(ip))out.push(ip);
 }
 return out.length?out:null;
}
function domains(){
 const curNet=snapshot.current_network_id??null;
 const forwards=prefs().forward_zones??[];
 const rebindings=prefs().private_domains??[];
 const validRebind=validFilterDomain(rebindingInput)&&!rebindings.includes(normalizeFilterDomain(rebindingInput));
 const parsedServers=parseForwardServers(forwardServers);
 const validFwd=validForwardDomain(forwardDomain)&&!!parsedServers;
 const zonesBlock=`<div class="toolbar"><span>${(prefs().zones??[]).length} ${esc(t('extension').toLowerCase())}(s)</span>${button('new-zone',t('newZone'),'primary')}</div><div class="card">${prefs().zones?.length?prefs().zones.map((z,i)=>`<details class="zone" data-suffix="${esc(z.suffix)}" open><summary>.${esc(z.suffix)} <span class="pill">${z.records.length}</span></summary>${z.records.map((r,j)=>`<div class="record"><span>${esc(r.host==='@'?z.suffix:r.host+'.'+z.suffix)}</span><code>${esc(r.ip)}</code><button data-remove-record="${i}:${j}" class="subtle" aria-label="${esc(t('remove'))}">×</button></div>`).join('')}<div class="actions"><button data-add-record="${i}">${esc(t('newRecord'))}</button><button data-remove-zone="${i}" class="danger">${esc(t('remove'))}</button></div></details>`).join(''):`<div class="empty"><strong>${esc(t('noneZones'))}</strong><p>${esc(t('noneZonesHint'))}</p>${button('new-zone-empty',t('newZone'),'primary')}</div>`}</div><p class="caption">${esc(t('privateNote'))}</p>`;
 const forwardBlock=section(t('forwardingTitle'),`<div class="content"><p class="caption">${esc(t('forwardingHelp'))}</p><form id="forward-form" class="inline-form"><input id="forward-domain" value="${esc(forwardDomain)}" placeholder="${esc(t('forwardingDomainPlaceholder'))}" maxlength="220" autocomplete="off" spellcheck="false"><input id="forward-servers" value="${esc(forwardServers)}" placeholder="${esc(t('forwardingServersPlaceholder'))}" maxlength="180" autocomplete="off" spellcheck="false"><button id="forward-add" class="primary" type="submit" ${busy||!canConfigure()||!validFwd?'disabled':''}>${esc(t('add'))}</button></form>${forwardError?`<p class="error">${esc(forwardError)}</p>`:(forwardDomain||forwardServers)&&!validFwd?`<p class="caption">${esc(t('forwardingInvalid'))}</p>`:''}</div>${forwards.length?forwards.map((f,i)=>{const activeNet=!f.network_id||(curNet&&f.network_id===curNet);const netLabel=!f.network_id?t('forwardingAnyNet'):activeNet?t('forwardingActiveNet'):t('forwardingOtherNet');return `<div class="row"><div class="details"><div><code>${esc(f.domain)}</code> → <code>${esc((f.servers??[]).join(', '))}</code></div><span class="act-badge ${activeNet?'good':''}">${esc(netLabel)}</span></div><button class="danger" data-remove-forward="${i}" ${busy?'disabled':''}>${esc(t('remove'))}</button></div>`;}).join(''):`<div class="content"><p class="caption">${esc(t('forwardingEmpty'))}</p></div>`}<div class="content"><p class="caption">⚠ ${esc(t('forwardingWarn'))}</p></div>`);
 const rebindingBlock=section(t('rebindingTitle'),`<div class="content"><p class="caption">${esc(t('rebindingHelp'))}</p><form id="rebinding-form" class="inline-form"><input id="rebinding-domain" value="${esc(rebindingInput)}" placeholder="${esc(t('rebindingPlaceholder'))}" maxlength="220" autocomplete="off" spellcheck="false"><button id="rebinding-add" class="primary" type="submit" ${busy||!canConfigure()||!validRebind?'disabled':''}>${esc(t('allow'))}</button></form></div>${rebindings.length?rebindings.map((d,i)=>`<div class="row"><code>${esc(d)}</code><button class="danger" data-remove-rebinding="${i}" ${busy?'disabled':''}>${esc(t('remove'))}</button></div>`).join(''):`<div class="content"><p class="caption">${esc(t('rebindingEmpty'))}</p></div>`}`);
 return zonesBlock+forwardBlock+rebindingBlock;
}
function activity(){
 const allRows=snapshot.activity??[];
 const blockedCount=allRows.filter(v=>!!v.blocked_by).length;
 const failedCount=allRows.filter(v=>!v.blocked_by&&v.result&&v.result!=='NOERROR').length;
 const rows=allRows.filter(v=>{
  if(filter&&!v.domain.toLowerCase().includes(filter.toLowerCase())&&!(v.blocked_alias??'').toLowerCase().includes(filter.toLowerCase()))return false;
  if(activityFilter==='blocked')return !!v.blocked_by;
  if(activityFilter==='failed')return !v.blocked_by&&v.result&&v.result!=='NOERROR';
  return true;
 });
 const canTest=powerConfirmed(snapshot,true)&&!busy&&!pending&&!slowPoll&&!pollError&&!activityTestResult?.pending&&validFilterDomain(activityTestDomain);
 const dnssecList=snapshot.status?.dnssec_exceptions??snapshot.dnssec_exceptions??[];
 const nowS=Math.floor(Date.now()/1000);
 const dnssecBanner=dnssecList.length?section(t('dnssecActiveTitle'),dnssecList.map(item=>{const mins=Math.max(1,Math.ceil((item.expires_at-nowS)/60));return `<div class="row"><div class="details"><code>${esc(item.domain)}</code><p>${esc(t('dnssecLeft').replace('{min}',String(mins)))}</p></div><button class="danger xs" data-dnssec-remove="${esc(item.domain)}" ${busy?'disabled':''}>${esc(t('dnssecRevoke'))}</button></div>`;}).join('')):'';
 const testServfail=activityTestResult&&!activityTestResult.pending&&activityTestResult.rcode===2&&validFilterDomain(activityTestResult.domain??activityTestDomain);
 const testCard=section(t('activityTestTitle'),`<div class="content"><p class="caption">${esc(t('activityTestIntro'))}</p>
  <form class="inline-form" id="activity-test-form"><input id="activity-test-domain" type="text" value="${esc(activityTestDomain)}" placeholder="${esc(t('activityTestPlaceholder'))}" maxlength="253" autocomplete="off" spellcheck="false" ${busy?'disabled':''}><button id="activity-test-run" class="primary" type="submit" ${canTest?'':'disabled'}>${esc(t('activityTestButton'))}</button><button id="activity-test-flush" type="button" ${canTest?'':'disabled'}>${esc(t('activityFlushRetry'))}</button></form>
  ${activityTestResult?`<p class="result ${activityTestResult.ok===false?'bad':activityTestResult.ok?'good':''}" role="status">${esc(activityTestResult.text)}</p>${testServfail?`<div class="inline-actions"><button class="danger xs" data-dnssec-add="${esc(activityTestResult.domain??activityTestDomain)}:900" ${busy?'disabled':''}>${esc(t('dnssecAllow15'))}</button><button class="danger xs" data-dnssec-add="${esc(activityTestResult.domain??activityTestDomain)}:3600" ${busy?'disabled':''}>${esc(t('dnssecAllow60'))}</button></div>`:''}${activityTestResult.addresses?.length?`<p class="caption">${esc(t('activityTestAddresses'))} : <code>${esc(activityTestResult.addresses.join(', '))}</code></p>`:''}${activityTestResult.raw?`<details><summary class="caption">${esc(t('activityTestDetails'))}</summary><pre class="caption">${esc(activityTestResult.raw)}</pre></details>`:''}`:''}
 </div>`);
 return testCard+dnssecBanner+section(t('recording'),row(t('recording'),t('recordingHint'),toggle('recording',prefs().activity_until>Date.now()/1000,t('recording'),!snapshot.installed)))+`<div class="toolbar"><input id="filter" type="search" placeholder="${esc(t('filter'))}" aria-label="${esc(t('filter'))}" value="${esc(filter)}"><div class="inline-actions"><button class="xs ${activityFilter==='all'?'active-seg':''}" data-activity-filter="all">${esc(t('activityFilterAll'))} (${allRows.length})</button><button class="xs ${activityFilter==='blocked'?'active-seg':''}" data-activity-filter="blocked">${esc(t('activityFilterBlocked'))} (${blockedCount})</button><button class="xs ${activityFilter==='failed'?'active-seg':''}" data-activity-filter="failed">${esc(t('activityFilterFailed'))} (${failedCount})</button>${button('clear',t('clear'),'subtle')}</div></div><div class="card scroll">${rows.length?`<table class="activity-table"><thead><tr><th>${esc(t('time'))}</th><th>${esc(t('domain'))}</th><th>${esc(t('answer'))}</th><th>${esc(t('elapsed'))}</th></tr></thead><tbody>${rows.map(v=>{const target=v.blocked_alias||v.domain;const badge=v.blocked_by?`<span class="act-badge warning">${esc(v.blocked_by)}</span>`:v.result==='SERVFAIL'?`<span class="act-badge bad">SERVFAIL</span>`:v.result==='NOERROR'?`<span class="act-badge good">NOERROR</span>`:`<span class="act-badge">${esc(v.result)}</span>`;return `<tr><td>${esc(new Date(v.at*1000).toLocaleTimeString(lang,{hour:'2-digit',minute:'2-digit',second:'2-digit'}))}</td><td class="domain">${esc(v.domain)}<br><small class="muted">${esc(v.kind)} · ${esc(t(v.source==='recursive'?'recursive':'cache'))}</small>${v.blocked_alias?`<br><span class="act-badge warning">↳ ${esc(t('activityViaCname'))} <code>${esc(v.blocked_alias)}</code></span>`:''}<div class="act-actions">${v.blocked_by?`<button class="xs" data-filter-allow="${esc(target)}">${esc(t(v.blocked_alias?'unblockAlias':'unblock'))}</button>`:`<button class="xs" data-act-block="${esc(v.domain)}">${esc(t('activityRowBlock'))}</button><button class="xs" data-filter-allow="${esc(v.domain)}">${esc(t('activityRowAllow'))}</button>`}${v.result==='SERVFAIL'?`<button class="danger xs" data-dnssec-add="${esc(v.domain)}:900">${esc(t('dnssecAllow15'))}</button>`:''}<button class="xs" data-act-flush="${esc(v.domain)}">${esc(t('activityRowCache'))}</button><button class="subtle xs" data-act-test="${esc(v.domain)}">${esc(t('activityRowTest'))}</button><button class="subtle xs" data-copy="${esc(v.domain)}">${esc(t('copy'))}</button></div></td><td>${badge}</td><td>${Number.isFinite(v.duration_ms)?esc(v.duration_ms.toFixed(v.duration_ms<1?2:0))+' ms':'—'}</td></tr>`;}).join('')}</tbody></table>`:`<div class="empty"><strong>${esc(t('activityEmpty'))}</strong><p>${esc(t('activityEmptyHint'))}</p></div>`}</div>`;
}
let lastExportDenied=false;
function help(){
 const {status,installed}=snapshot;
 const healthy=running()&&status?.health?.state==='healthy';
 const currentFailure=installed&&!slowPoll&&!pollError&&['error','unavailable'].includes(status?.phase)&&status.message;
 const detail=error||currentFailure||status?.last_refresh_error||(!healthy?snapshot.previous_error?.message:null);
 const root=slowPoll||pollError?'unverified':running()&&status?.root_in_use?'verified':running()?(relayLabel()?'relayRoot':'remoteRoot'):'waiting';
 const notes=updateInfo?(lang==='fr'?updateInfo.notes_fr:updateInfo.notes_en)??[]:[];
 const updateBody=row(t('version'),'',`<div class="inline-actions"><span class="version">${esc(snapshot.app_version||'—')}</span><button id="check-updates" class="xs" ${updateChecking?'disabled':''}>${esc(t(updateChecking?'updatesChecking':'updatesCheckNow'))}</button></div>`)+
  (updateInfo?.available?`<div class="content"><div class="update-box"><div class="inline-actions"><strong>${esc(t('updatesAvailable').replace('{version}',updateInfo.latest_version))}</strong><span class="act-badge good">✓ ${esc(t('updatesVerified'))}</span></div>${notes.length?`<ul class="update-notes">${notes.map(n=>`<li>${esc(n)}</li>`).join('')}</ul>`:''}<div><button class="primary xs" data-open-support="download">${esc(t('updatesDownload'))}</button></div></div></div>`:updateInfo?`<div class="content"><p class="caption">${esc(t('updatesUpToDate').replace('{version}',updateInfo.current_version))}</p></div>`:'')+
  (updateError?`<div class="content"><p class="error">${esc(updateError)}</p></div>`:'')+
  row(t('updatesAuto'),t('updatesAutoHelp'),toggle('auto-updates',snapshot.auto_check_updates===true,t('updatesAuto'),typeof snapshot.auto_check_updates!=='boolean'));
 return section(t('updatesSection'),updateBody)+
  section('KORBEN DNS',row(t('service'),'',`<span class="pill">${esc(t(installed?'installed':'notInstalled'))}</span>`)+row(t('root'),'',`<span class="pill">${esc(t(root))}</span>`))+
  section(t('export'),`<div class="content"><p class="caption">${esc(t('exportHelp'))}</p><div>${button('export',t('export'))}</div>
   ${snapshot.startup_diagnostics?.last_engine_failure?.code==='local_port_53_in_use'?`<p>${esc(t('lastPortBusy'))}</p>`:''}
   ${lastExportDenied?`<p role="status">${esc(t('deniedProbes'))}</p>`:''}</div>`)+
  section(t('service'),`<div class="content"><p class="caption">${esc(t('repairHelp'))}</p><div>${button('repair',t('repair'))}</div><p class="caption">${esc(t('uninstallHelp'))}</p><div>${button('uninstall',t('uninstall'),'danger')}</div></div>`)+
  (detail?`<details class="card"><summary class="row">${esc(t('errorDetail'))}</summary><div class="content caption">${esc(detail)}</div></details>`:'');
}
function support(){
 return `<section class="card support-hero"><div class="content"><div class="support-header"><img class="mascot" src="mascot.svg" alt=""><div><h3>${esc(t('madeWithLove'))}</h3><p class="caption">korben.info · Patreon</p></div></div><p>${esc(t('supportBody'))}</p><div class="inline-actions"><button id="support-open" class="primary" data-open-support="patreon">${esc(t('supportButton'))}</button><button id="support-site" data-open-support="site">${esc(t('visitSite'))}</button><button id="support-copy" class="subtle" data-copy="${PATREON_URL}">${esc(t('copyLink'))}</button></div><p class="caption">${esc(t('supportNote'))}</p></div></section>`+
  section(t('supportTransparency'),row(t('supportFreeTitle'),t('supportFreeDetail'),'')+`<div class="row"><div class="details"><strong>${esc(t('supportOfficialLink'))}</strong><code>${PATREON_URL}</code></div><button id="support-copy-url" class="subtle" data-copy="${PATREON_URL}">${esc(t('copy'))}</button></div><div class="row"><div class="details"><strong>${esc(t('supportSiteLink'))}</strong><code>${KORBEN_SITE_URL}</code></div><button id="support-copy-site" class="subtle" data-copy="${KORBEN_SITE_URL}">${esc(t('copy'))}</button></div>`);
}
function settingsMarkup(){
 const content=({general,domains,filters,activity,help,support}[page]??help)()+
  (page==='help'&&canRestore(snapshot)?section(t('restoreNetwork'),`<div class="content"><p class="caption">${esc(t('restoreHint'))}</p><div>${button('restore',t('restoreNetwork'))}</div></div>`):'');
 const guarded=['domains','filters','activity'].includes(page);
 const warning=error||pollError||(slowPoll?t('waitingForService'):'')||(!verifiedPreferences()&&!['help','support'].includes(page)?t(snapshot.installed?'freshSettings':'enableFirst'):'');
 return `<div class="settings"><nav class="sidebar" aria-label="${esc(t('settings'))}"><h1>KORBEN DNS</h1>${['general','domains','filters','activity','help','support'].map(p=>`<button data-page="${p}" class="${p===page?'active':''}" ${p===page?'aria-current="page"':''}>${esc(t(p))}</button>`).join('')}<button data-page="home" class="back">← ${esc(t('back'))}</button></nav>
  <main class="page"><header><h2>${esc(t(page))}</h2><p>${esc(t(page==='general'?'generalIntro':page==='domains'?'domainsIntro':page==='filters'?'filtersIntro':page==='activity'?'activityIntro':page==='support'?'supportIntro':'helpIntro'))}</p></header>
   ${warning?`<p class="notice warning" role="alert">${esc(warning)}</p>`:''}
   ${guarded?`<fieldset class="settings-content" ${canConfigure()?'':'disabled'}>${content}</fieldset>`:content}
  </main></div>`;
}
let toastTimer;function toast(message){$('#toast').textContent=message;$('#toast').classList.add('visible');clearTimeout(toastTimer);toastTimer=setTimeout(()=>$('#toast').classList.remove('visible'),3500);}
function render(){
 const app=$('#app');
 const markup=page==='home'?home():settingsMarkup();
 document.documentElement.lang=lang;
 app.setAttribute('aria-busy','false');
 if(markup===lastMarkup)return;
 const samePage=lastPage===page;
 const focus=document.activeElement;
 const selection=focus?.selectionStart==null?null:[focus.selectionStart,focus.selectionEnd];
 const scroll=samePage?app.querySelector('.scroll')?.scrollTop:0;
 const closed=samePage?[...app.querySelectorAll('.zone:not([open])')].map(zone=>zone.dataset.suffix):[];
 lastMarkup=markup;lastPage=page;
 app.innerHTML=markup;
 if(scroll&&app.querySelector('.scroll'))app.querySelector('.scroll').scrollTop=scroll;
 if(closed.length)for(const zone of app.querySelectorAll('.zone'))if(closed.includes(zone.dataset.suffix))zone.open=false;
 if(samePage&&focus?.id){
  const replacement=document.getElementById(focus.id);
  if(replacement&&!replacement.disabled&&replacement!==focus){
   replacement.focus({preventScroll:true});
   if(selection&&['text','search'].includes(replacement.type))replacement.setSelectionRange(...selection);
  }
 }
}
function acceptSnapshot(value){
 if(typeof value?.status?.running!=='boolean'||typeof value.status.phase!=='string'||typeof value.installed!=='boolean')throw Error(t('unavailable'));
 const {language,platform,app_version,autostart,startup_dns,window_at_login,auto_check_updates}=snapshot;
 snapshot={language,platform,app_version,autostart,startup_dns,window_at_login,auto_check_updates,...value};
 lang=snapshot.language==='fr'?'fr':'en';
 if(snapshot.auto_check_updates===true&&!autoUpdateTriggered){
  autoUpdateTriggered=true;
  void checkUpdates(true);
 }
 pollError='';slowPoll=false;
 if(!verifiedPreferences())filterDecision=null;
 if(testResult?.at&&(Date.now()<testResult.at||Date.now()-testResult.at>150000))testResult=null;
 if(testResult?.context&&testResult.context!==testContext(snapshot))testResult={text:t('staleTest')};
 if(pending&&!pending.inFlight&&(powerConfirmed(snapshot,pending.enabled)||['error','unavailable'].includes(snapshot.status.phase)))pending=null;
}
async function refresh(){
 if(polling||busy||pending?.inFlight)return;
 polling=true;
 const epoch=snapshotEpoch;
 const slow=setTimeout(()=>{
  if(epoch!==snapshotEpoch)return;
  slowPoll=true;testResult=null;render();
 },10000);
 try{
  const value=await invoke('snapshot');
  if(epoch!==snapshotEpoch)return;
  acceptSnapshot(value);
 }catch(reason){
  if(epoch!==snapshotEpoch)return;
  slowPoll=false;
  pollError=localizeError(reason,lang)||t('unavailable');
  testResult=null;
 }finally{
  clearTimeout(slow);
  polling=false;
  if(epoch===snapshotEpoch)render();
  else if(!busy&&!pending?.inFlight)void refresh();
 }
}
async function action(name,args={},localError=false){
 if(busy||pending){if(localError)throw Error(t('freshSettings'));return null;}
 busy=true;
 const epoch=++snapshotEpoch;
 if(!localError)error='';
 render();
 let received=false;
 try{
  const result=await invoke(name,args);
  if(epoch!==snapshotEpoch){if(localError)throw Error(t('freshSettings'));return null;}
  if(result?.status){acceptSnapshot(result);received=true;}
  if(name==='restore_network'&&args.quitAfter&&result?.restored===true)received=true;
  if(name==='autostart')snapshot.autostart=result;
  if(name==='set_startup_dns')snapshot.startup_dns=result;
  if(name==='set_window_at_login')snapshot.window_at_login=result;
  if(name==='set_auto_check_updates')snapshot.auto_check_updates=result;
  return result;
 }catch(reason){
  if(localError)throw reason;
  if(epoch===snapshotEpoch)error=localizeError(reason,lang);
  return null;
 }finally{
  busy=false;
  if(name==='restore_network'&&!received)pollError=t('inspecting');
  render();
  if(!received)void refresh();
 }
}
async function savePrefs(value,local=false){
 if(!canConfigure()){
  if(local)throw Error(t('freshSettings'));
  render();return null;
 }
 return action('configure',{preferences:value},local);
}
function beginPower(enabled){
 snapshotEpoch++;error='';testResult=null;
 pending={enabled,at:performance.now(),inFlight:true};render();
 return pending;
}
async function setPower(enabled){
 if(pending||busy)return;
 const request=beginPower(enabled);
 try{
  const value=await invoke('power',{enabled});
  if(pending!==request)return;
  request.inFlight=false;
  acceptSnapshot(value);
  if(pending===request)void refresh();
 }catch(reason){
  if(pending!==request)return;
  pending=null;error=localizeError(reason,lang);
  void refresh();
 }
 render();
}
async function runTest(){
 const context=testContext(snapshot);
 if(!context||busy||pending||slowPoll||pollError||testResult?.pending)return;
 const request={pending:true,text:t('checkingConnection'),context};
 error='';testResult=request;render();
 const timeout=setTimeout(()=>{
  if(testResult!==request)return;
  testResult={ok:false,text:t('testTimeout')};render();
 },12000);
 try{
  const reply=await invoke('connection_test');
  if(testResult!==request)return;
  const time=new Date().toLocaleTimeString(lang,{hour:'2-digit',minute:'2-digit',second:'2-digit'});
  const report=connectionReport(reply,t,lang);
  testResult={...report,text:`${time} · ${report.text}`,context,at:Date.now()};
 }catch(reason){
  if(testResult!==request)return;
  testResult={text:localizeError(reason,lang)||t('failed'),ok:false,context};
 }finally{clearTimeout(timeout);}
 render();
}
async function runActivityTest(flushFirst=false){
 const target=normalizeFilterDomain(activityTestDomain);
 if(!validFilterDomain(target)||!powerConfirmed(snapshot,true)||busy||pending||slowPoll||pollError||activityTestResult?.pending)return;
 const request={pending:true,text:`${target} · ${t('checkingConnection')}`,domain:target};
 activityTestResult=request;render();
 const timeout=setTimeout(()=>{
  if(activityTestResult!==request)return;
  activityTestResult={ok:false,text:t('testTimeout'),domain:target};render();
 },12000);
 try{
  if(flushFirst)await invoke('flush_domain',{domain:target});
  const reply=await invoke('connection_test',{domain:target});
  if(activityTestResult!==request)return;
  const time=new Date().toLocaleTimeString(lang,{hour:'2-digit',minute:'2-digit',second:'2-digit'});
  const report=connectionReport(reply,t,lang);
  activityTestResult={...report,domain:target,rcode:reply?.local?.rcode,text:`${time} · ${report.text}`,addresses:reply?.local?.addresses??[],raw:JSON.stringify(reply,null,2)};
 }catch(reason){
  if(activityTestResult!==request)return;
  activityTestResult={text:localizeError(reason,lang)||t('failed'),ok:false,domain:target};
 }finally{clearTimeout(timeout);}
 render();
}
async function checkUpdates(silent=false){
 if(updateChecking)return;
 updateChecking=true;if(!silent)updateError='';render();
 try{
  updateInfo=await invoke('check_updates');
  updateError='';
 }catch(reason){
  if(!silent)updateError=t('updatesFailed');
 }finally{
  updateChecking=false;render();
 }
}
async function addRebindingDomain(){
 const d=normalizeFilterDomain(rebindingInput);
 if(!canConfigure()||!validFilterDomain(d))return;
 const v=structuredClone(prefs());
 v.private_domains=[...(v.private_domains??[])];
 if(v.private_domains.includes(d))return;
 v.private_domains.push(d);
 if(await savePrefs(v)){rebindingInput='';render();}
}
async function addForwardZone(){
 const domain=String(forwardDomain??'').trim().replace(/^\.+|\.+$/g,'').toLowerCase();
 const servers=parseForwardServers(forwardServers);
 if(!canConfigure()||!validForwardDomain(domain)||!servers)return;
 forwardError='';
 const v=structuredClone(prefs());
 v.forward_zones=[...(v.forward_zones??[])].filter(f=>f.domain!==domain);
 const entry={domain,servers};
 if(snapshot.current_network_id)entry.network_id=snapshot.current_network_id;
 v.forward_zones.push(entry);
 try{
  await savePrefs(v,true);
  forwardDomain='';forwardServers='';
 }catch(reason){forwardError=localizeError(reason,lang);}
 render();
}
function confirmDnssecException(domain,seconds){
 const mins=Math.round(seconds/60);
 modal(t('dnssecConfirmTitle'),`<p class="caption">${esc(t('dnssecConfirmBody').replace('{domain}',domain).replace('{min}',String(mins)))}</p>`,t('dnssecConfirmAction'),async()=>{
  await action('add_dnssec_exception',{domain,seconds},true);
 });
}
function navigate(next){page=next;error='';render();invoke('resize',{settings:next!=='home'}).catch(()=>{});}
function exitChoice(quitAfter){
 const dialog=$('#dialog');
 if(busy||pending||dialog.open)return;
 if(quitAfter)return action('quit');
 if(!canRestore(snapshot))return null;
 dialog.innerHTML=`<div class="exit-choice">
  <h2 id="exit-title">${esc(t('restoreConfirm'))}</h2>
  <p>${esc(t('restoreHint'))}</p>
  <button id="exit-restore" class="primary">${esc(t('restoreNetwork'))}</button>
  <p id="exit-status" role="status" aria-live="polite"></p>
  <button id="exit-cancel" class="subtle" autofocus>${esc(t('cancel'))}</button></div>`;
 dialog.setAttribute('aria-labelledby','exit-title');
 let saving=false;
 dialog.oncancel=event=>{if(saving)event.preventDefault();};
 dialog.onclose=()=>{dialog.removeAttribute('aria-labelledby');dialog.oncancel=null;};
 $('#exit-cancel').onclick=()=>dialog.close();
 $('#exit-restore').onclick=async()=>{
  if(saving||busy||pending||!canRestore(snapshot))return;
  saving=true;testResult=null;
  const status=$('#exit-status');
  status.className='caption';status.textContent=t('restoring');
  for(const control of dialog.querySelectorAll('button'))control.disabled=true;
  try{
   const receipt=await action('restore_network',{quitAfter:false},true);
   if(receipt?.restored!==true)throw 'RESTORE_UNCONFIRMED';
   dialog.close();
   toast(t('restoredDNS'));
  }catch(reason){
   status.className='error';status.textContent=localizeError(reason,lang);
   saving=false;
   for(const control of dialog.querySelectorAll('button'))control.disabled=false;
  }
 };
 dialog.showModal();
}
function modal(title,body,confirm,submit,validate=()=>true){const d=$('#dialog');d.innerHTML=`<form id="modal-form"><h2>${esc(title)}</h2><div class="form">${body}</div><p class="hint" id="form-hint" role="status"></p><div class="actions"><button type="button" id="modal-cancel" class="subtle">${esc(t('cancel'))}</button><button class="primary" id="modal-submit" type="submit">${esc(confirm)}</button></div></form>`;$('#modal-cancel').onclick=()=>d.close();let saving=false;const check=()=>{$('#modal-submit').disabled=saving||!validate();};d.addEventListener('input',check);d.onclose=()=>d.removeEventListener('input',check);$('#modal-form').onsubmit=async e=>{e.preventDefault();if(saving||!validate())return;saving=true;check();try{await submit();d.close();}catch(e){$('#form-hint').textContent=localizeError(e,lang);$('#form-hint').className='hint error';saving=false;$('#modal-submit').disabled=false;}};d.showModal();check();d.querySelector('input')?.focus();}
function newZone(){if(!snapshot.installed){toast(t('enableFirst'));return;}modal(t('newZone'),`<label class="field">${esc(t('extension'))}<input id="zone-input" autocapitalize="none" autocomplete="off" spellcheck="false" maxlength="65"></label><p class="caption">${esc(t('zoneHint'))}</p>`,t('add'),async()=>{const v=structuredClone(prefs());v.zones.push({suffix:normalizeSuffix($('#zone-input').value),records:[]});await savePrefs(v,true);},()=>{const suffix=normalizeSuffix($('#zone-input').value),duplicate=prefs().zones.some(z=>z.suffix===suffix),valid=validSuffix(suffix);$('#form-hint').textContent=duplicate?t('duplicateZone'):suffix&&!valid?t('invalidZone'):'';return valid&&!duplicate;});}
function addRecord(index){const zone=prefs().zones[index];modal(t('newRecord'),`<p class="caption">.${esc(zone.suffix)}</p><label class="field">${esc(t('host'))}<input id="host-input" autocapitalize="none" autocomplete="off" spellcheck="false" maxlength="180"></label><label class="field">${esc(t('ip'))}<input id="ip-input" autocapitalize="none" autocomplete="off" spellcheck="false" maxlength="64"></label><p class="caption">${esc(t('hostHint'))}</p>`,t('add'),async()=>{const v=structuredClone(prefs());const current=v.zones.find(item=>item.suffix===zone.suffix);if(!current)throw Error(t('freshSettings'));current.records.push({host:normalizeHost($('#host-input').value),ip:canonicalIP($('#ip-input').value)});await savePrefs(v,true);},()=>{const host=normalizeHost($('#host-input').value),ip=canonicalIP($('#ip-input').value),duplicate=duplicateRecord(prefs().zones.find(z=>z.suffix===zone.suffix)??zone,host,ip);$('#form-hint').textContent=duplicate?t('duplicate'):host&&!validHost(host)?t('invalidHost'):$('#ip-input').value&&!ip?t('invalidIP'):'';return validHost(host)&&!!ip&&!duplicate;});}
function confirm(title,callback){modal(title,'',t('remove'),callback);}
document.addEventListener('change',e=>{
 if(e.target.id==='relay-mode')editRelayField('mode',e.target.value,true);
 if(e.target.id==='fallback-mode')selectFallbackMode(e.target.value);
});
document.addEventListener('input',e=>{
 if(e.target.id==='relay-url')editRelayField('url',e.target.value);
 if(e.target.id==='relay-ip')editRelayField('bootstrap_ip',e.target.value);
 if(e.target.id==='fallback-label')editFallbackField('label',e.target.value);
 if(e.target.id==='fallback-host')editFallbackField('tls_name',e.target.value);
 if(e.target.id==='fallback-addresses')editFallbackField('addresses',e.target.value);
 if(e.target.id==='fallback-port')editFallbackField('port',e.target.value);
 if(e.target.id==='activity-test-domain'){
  activityTestDomain=e.target.value;
  const disabled=!powerConfirmed(snapshot,true)||busy||pending||slowPoll||pollError||!!activityTestResult?.pending||!validFilterDomain(activityTestDomain);
  const btn=$('#activity-test-run');if(btn)btn.disabled=disabled;
  const fbtn=$('#activity-test-flush');if(fbtn)fbtn.disabled=disabled;
 }
 if(e.target.id==='rebinding-domain'){
  rebindingInput=e.target.value;
  const btn=$('#rebinding-add');
  if(btn)btn.disabled=busy||!canConfigure()||!validFilterDomain(rebindingInput)||(prefs().private_domains??[]).includes(normalizeFilterDomain(rebindingInput));
 }
 if(e.target.id==='forward-domain'||e.target.id==='forward-servers'){
  if(e.target.id==='forward-domain')forwardDomain=e.target.value;
  else forwardServers=e.target.value;
  forwardError='';
  const btn=$('#forward-add');
  if(btn)btn.disabled=busy||!canConfigure()||!validForwardDomain(forwardDomain)||!parseForwardServers(forwardServers);
 }
});
document.addEventListener('input',e=>{if(e.target.id==='filter'){filter=e.target.value;render();}if(e.target.id==='filter-block-rule'){filterBlockRule=e.target.value;updateBlockForm();}if(e.target.id==='filter-exception'){filterException=e.target.value;$('#filter-allow').disabled=!canConfigure()||!validFilterDomain(filterException)||filterSettings().allow.includes(normalizeFilterDomain(filterException));}if(e.target.id==='filter-check-name'){filterTestName=e.target.value;filterDecision=null;document.getElementById('filter-decision')?.remove();$('#filter-check').disabled=!canConfigure()||!validFilterDomain(filterTestName);}});
document.addEventListener('click',async e=>{const b=e.target.closest('button');if(!b||b.disabled)return;if(b.dataset.page){navigate(b.dataset.page);return;}
 if(b.dataset.openSupport!==undefined){try{await invoke('open_support_url',{target:b.dataset.openSupport});}catch(reason){toast(localizeError(reason,lang));}return;}
 if(b.dataset.copy!==undefined&&b.id!=='copy-local'){try{await invoke('copy',{value:b.dataset.copy});toast(t('copied'));}catch(reason){toast(localizeError(reason,lang));}return;}
 if(b.dataset.filterAllow!==undefined){await allowFilterDomain(b.dataset.filterAllow);return;}
 if(b.dataset.filterPause!==undefined){await action('pause_filters',{seconds:Number(b.dataset.filterPause)});return;}
 if(b.dataset.filterSubdomains!==undefined){await editFilters(f=>{const s=f.sources[Number(b.dataset.filterSubdomains)];s.include_subdomains=!s.include_subdomains;});return;}
 if(b.dataset.activityFilter!==undefined){activityFilter=b.dataset.activityFilter;render();return;}
 if(b.dataset.actBlock!==undefined){const d=normalizeFilterDomain(b.dataset.actBlock);if(validFilterDomain(d)){await editFilters(f=>{const rule=`||${d}^`;if(!f.block.includes(rule)&&f.block.length<512){f.block.push(rule);f.enabled=true;}});}return;}
 if(b.dataset.actFlush!==undefined){const d=b.dataset.actFlush;try{await invoke('flush_domain',{domain:d});toast(t('activityCacheFlushed').replace('{domain}',d));}catch(reason){toast(localizeError(reason,lang));}return;}
 if(b.dataset.actTest!==undefined){activityTestDomain=b.dataset.actTest;render();await runActivityTest(false);return;}
 if(b.dataset.dnssecAdd!==undefined){const [dom,sec]=b.dataset.dnssecAdd.split(':');confirmDnssecException(dom,Number(sec)||900);return;}
 if(b.dataset.dnssecRemove!==undefined){await action('remove_dnssec_exception',{domain:b.dataset.dnssecRemove});return;}
 if(b.dataset.removeRebinding!==undefined){const v=structuredClone(prefs());v.private_domains=[...(v.private_domains??[])];v.private_domains.splice(Number(b.dataset.removeRebinding),1);await savePrefs(v);return;}
 if(b.dataset.removeForward!==undefined){const v=structuredClone(prefs());v.forward_zones=[...(v.forward_zones??[])];v.forward_zones.splice(Number(b.dataset.removeForward),1);await savePrefs(v);return;}
 if(b.dataset.filterRemove!==undefined){await editFilters(f=>f.sources.splice(Number(b.dataset.filterRemove),1));return;}
 if(b.dataset.filterToggle!==undefined){await editFilters(f=>{const s=f.sources[Number(b.dataset.filterToggle)];s.enabled=!s.enabled;});return;}
 if(b.id==='filter-block-add'){e.preventDefault();await addPersonalBlock();return;}
 if(b.dataset.filterUnblockRule!==undefined){await editFilters(f=>f.block.splice(Number(b.dataset.filterUnblockRule),1));return;}
 if(b.dataset.filterUnallow!==undefined){await editFilters(f=>f.allow.splice(Number(b.dataset.filterUnallow),1));return;}
 if(b.dataset.addRecord!==undefined){addRecord(Number(b.dataset.addRecord));return;}
 if(b.dataset.removeZone!==undefined){const suffix=prefs().zones[Number(b.dataset.removeZone)].suffix;confirm(t('deleteZone'),async()=>{const v=structuredClone(prefs());const index=v.zones.findIndex(zone=>zone.suffix===suffix);if(index<0)throw Error(t('freshSettings'));v.zones.splice(index,1);await savePrefs(v,true);});return;}
 if(b.dataset.removeRecord!==undefined){const [i,j]=b.dataset.removeRecord.split(':').map(Number);const v=structuredClone(prefs());v.zones[i].records.splice(j,1);await savePrefs(v);return;}
 switch(b.id){
 case'relay-cancel':relayEditor=null;relayError='';render();break;
 case'fallback-always':await toggleFallbackAlways();break;
 case'fallback-custom-cancel':fallbackCustomOpen=false;fallbackDraft=null;fallbackError='';render();break;
 case'repair-system-dns':await action('repair_system_dns');break;
 case'filter-enable':await editFilters(f=>f.enabled=!f.enabled);break;
 case'filter-add':addFilterList();break;
 case'filter-adguard':if(!snapshot.installed){toast(t('enableFirst'));break;}if(snapshot.installed&&filterSettings().sources.length<8&&!filterSettings().sources.some(s=>s.url===ADGUARD_DNS)){await editFilters(f=>{f.sources.push({name:'AdGuard DNS',url:ADGUARD_DNS,enabled:true});f.enabled=true;});}break;
 case'filter-refresh':await action('refresh_filters');break;
 case'filter-check':filterDecision=await action('check_filter',{domain:filterTestName});render();break;
 case'filter-allow':await allowFilterDomain(filterException);break;case'power':await setPower(!running());break;case'quit':await exitChoice(true);break;case'new-zone':case'new-zone-empty':newZone();break;
 case'copy-local':try{const address=b.dataset.copy||'127.0.0.1';await invoke('copy',{value:address});toast(t('copied'));}catch(reason){toast(localizeError(reason,lang));}break;
 case'share':case'manage':case'recording':{const v=structuredClone(prefs());if(b.id==='share')v.share_lan=!v.share_lan;if(b.id==='manage')v.manage_system_dns=!v.manage_system_dns;if(b.id==='recording')v.activity_until=v.activity_until>Date.now()/1000?0:Math.floor(Date.now()/1000)+299;await savePrefs(v);break;}
 case'activity-test-flush':await runActivityTest(true);break;
 case'check-updates':await checkUpdates(false);break;
 case'auto-updates':await action('set_auto_check_updates',{enabled:snapshot.auto_check_updates!==true});break;
 case'boot':await action('autostart',{enabled:!snapshot.autostart});break;
 case'startup-dns':await action('set_startup_dns',{enabled:snapshot.startup_dns===false});break;
 case'login-window':await action('set_window_at_login',{enabled:snapshot.window_at_login!==true});break;
 case'test':await runTest();break;
 case'clear':await action('clear_activity');break;
 case'export':{
  const result=await action('export_diagnostics');
  if(result){lastExportDenied=result.authority_access_denied_10013>0;render();toast(t('saved'));}
  break;
 }
 case'repair':modal(t('repairConfirm'),`<p class="caption">${esc(t('repairHelp'))}</p>`,t('repair'),async()=>{await action('repair',{},true);});break;
 case'uninstall':confirm(t('uninstallConfirm'),async()=>{await action('uninstall',{},true);});break;
 case'restore':exitChoice(false);break;
 case'power-off':await setPower(false);break;
 }});
function initialize(){
 const listen=window.__TAURI__.event.listen;
 listen('quit-requested',()=>exitChoice(true));
 listen('quit-intent',()=>{busy=true;beginPower(false);});
 listen('quit-error',event=>{busy=false;pending=null;error=localizeError(event.payload,lang);render();void refresh();});
 listen('navigate',event=>navigate(event.payload));
 listen('power-intent',event=>beginPower(event.payload));
 listen('power-result',event=>{
  if(pending)pending.inFlight=false;
  if(!event.payload.ok){pending=null;error=localizeError(event.payload.error,lang);render();}
  void refresh();
 });
 void refresh();
 setInterval(()=>{
  if(pending&&!busy&&performance.now()-pending.at>=90000){pending=null;error=t('timeout');render();}
  if(!document.hidden||pending)void refresh();
 },2500);
 document.addEventListener('visibilitychange',()=>{if(!document.hidden)void refresh();});
}
if(window.__TAURI__){
 initialize();
}else{$('#app').textContent='KORBEN DNS requires the desktop application.';}
