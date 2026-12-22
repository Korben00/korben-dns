import {activeRelay} from './relay.js';
import {activeFallback} from './fallback.js';
import {canonicalIP} from './domain.js';

export const homeStrings = {
 localEngine:['Local resolver','Moteur local'],systemDNS:['System DNS','DNS système'],
 currentDNS:['Current DNS','DNS actuel'],
 otherDNS:['Other DNS','Autre DNS'],noDNS:['No DNS announced','Aucun DNS annoncé'],
 wireguardConflictShort:['WireGuard conflict','Conflit WireGuard'],
 wireguardConflict:['DNS conflict with WireGuard','Conflit DNS avec WireGuard'],
 wireguardConflictHint:['A WireGuard tunnel mixes its DNS with 127.0.0.1. Set an exclusive DNS priority on the WireGuard profile, or use split-DNS per domain.','Un tunnel WireGuard mélange ses DNS avec 127.0.0.1. Mettez une priorité DNS exclusive sur le profil WireGuard, ou utilisez du split-DNS par domaine.'],
 unverified:['Unverified','Non vérifié'],uncertain:['Status unconfirmed','État à confirmer'],
 connecting:['Contacting the service…','Connexion au service…'],
 waitingForService:['Waiting for the local service to respond…','En attente de la réponse du service local…'],
 engineFailed:['DNS startup failed','Échec du démarrage du DNS'],
 localDenied:['Access to DNS port 53 blocked','Accès au port DNS 53 bloqué'],
 thirdPartyDNS:['Another program already manages DNS','Un autre programme gère déjà vos DNS'],
 localDeniedHint:['Another program (VPN, antivirus or firewall) is blocking access to DNS port 53 on this computer.','Un autre programme (VPN, antivirus ou pare-feu) bloque l’accès au port DNS 53 sur cet ordinateur.'],
 port53Blocked:['DNS port 53 unreachable','Port DNS 53 inaccessible'],
 port53BlockedHint:['Your ISP, network, or another program is blocking DNS port 53. Check your VPN, firewall, or internet connection.','Votre fournisseur d’accès Internet, votre réseau ou un autre programme bloque le port DNS 53. Vérifiez votre VPN, votre pare-feu ou votre connexion Internet.'],
 serviceTimeout:['Service response timed out','Délai de réponse du service dépassé'],
 portBusy:['DNS port 53 already in use','Port DNS 53 déjà utilisé'],
 portBusyHint:['Another program already manages DNS on port 53 on this computer. Disable it to start KORBEN DNS.','Un autre programme gère déjà les DNS sur le port 53 de cet ordinateur. Désactivez-le pour démarrer KORBEN DNS.'],
 engineFailedHint:['The service responded, but the local resolver could not start. Open Help for diagnostics.','Le service répond, mais le moteur DNS n’a pas pu démarrer. Ouvrez Aide pour obtenir un diagnostic.'],
 staleHint:['Could not verify the latest service information. Retrying automatically.','Les dernières informations du service n’ont pas pu être vérifiées. Nouvelle tentative automatique.'],
 limited:['Limited check','Contrôle limité'],limitedHint:['Your rules restrict the test domains. The resolver still honors your rules.','Vos règles limitent les domaines de contrôle. Elles restent respectées.'],
 stoppingHint:['Stopping the resolver and restoring network DNS…','Arrêt du moteur et rétablissement des DNS du réseau…'],
 setupHint:['Enable DNS to install your local resolver.','Activez le DNS pour installer votre résolveur local.'],
 pausedNetwork:['Local DNS is disabled. Network DNS is active.','Le DNS local est désactivé. Les DNS du réseau sont actifs.'],
 idleFilters:['Off','Désactivés'],pausedFilters:['Paused','En pause'],updatingFilters:['Updating…','Actualisation…'],
 checkLists:['Check lists','Listes à vérifier'],oneRule:['1 rule','1 règle'],rulesCount:['rules','règles'],
 checkingConnection:['Testing korben.info and the system DNS…','Test de korben.info et du DNS système…'],
 testTimeout:['Test timed out. Try again.','Le test a dépassé le délai prévu. Réessayez.'],
 resolved:['Address received','Adresse reçue'],noAnswer:['No confirmed response','Réponse non confirmée'],
 noAddress:['No IPv4 address returned','Aucune adresse IPv4 reçue'],
 routeOK:['System test name resolved by KORBEN DNS.','Nom de contrôle système résolu par KORBEN DNS.'],
 routeFailed:['System test name not confirmed. Check your DNS or VPN.','Nom de contrôle système non confirmé. Vérifiez le DNS ou le VPN.'],
 routeUnknown:['System DNS test inconclusive.','Test du DNS système non concluant.'],
 staleTest:['DNS changed. Run the test again.','Le chemin DNS a changé. Relancez le test.'],
 freshSettings:['Settings not verified. Wait for the next service check.','Réglages non vérifiés. Attendez la prochaine lecture du service.'],
 quitChoice:['Restore network DNS and quit?','Rétablir les DNS du réseau et quitter ?'],
 restoreQuit:['Restore network DNS and quit','Rétablir les DNS du réseau et quitter'],
 restoreHint:['Restoring the previous DNS stops the resolver and its protections. The network will handle your DNS requests. Administrator approval is required.','La restauration arrête le moteur et ses protections. Le réseau reprend vos requêtes DNS. Une autorisation administrateur est nécessaire.'],
 restoring:['Restoring and checking DNS settings…','Restauration et vérification des DNS…'],
 restoredDNS:['Network DNS settings confirmed.','Réglages DNS du réseau confirmés.'],
 quitOptions:['Disabling or quitting automatically restores network DNS.','Désactiver ou quitter rétablit automatiquement les DNS du réseau.'],
 inspecting:['Checking network interfaces…','Vérification des interfaces réseau…'],
 madeWithLove:['Made with ❤️ by Korben','Fait avec ❤️ par Korben'],
 madeWithLovePrefix:['Made with ❤️ by','Fait avec ❤️ par'],
 supportMe:['Support me','Soutenez-moi'],
 networkYielded:['Network DNS','DNS du réseau'],
 networkYieldedHint:['This network blocks direct DNS. Network DNS is used temporarily; local filtering and DNSSEC are paused until direct access returns.','Ce réseau bloque le DNS direct. Les DNS du réseau sont utilisés temporairement ; le filtrage et DNSSEC sont en pause jusqu’au retour de l’accès direct.'],
 filtersPausedBanner:['Filters paused · {min} min left','Filtres en pause · {min} min'],
 filtersPausedResume:['Resume','Reprendre'],
 filtersPausedShort:['Paused ({min} min)','En pause ({min} min)'],
 pauseFiltersQuick:['Pause filters','Pause filtres'],
 updateAvailableBanner:['Version {version} available','Version {version} disponible'],
 updateAvailableView:['View','Voir'],
 dnssecActivePill:['{n} temporary DNSSEC exception(s)','{n} exception(s) DNSSEC active(s)'],
};

export const canRestore = snapshot => snapshot.installed===true&&snapshot.owner_matches===true;

function engineStarted(status) {
 return status?.running===true&&['recursive_local_root','recursive_remote_root'].includes(status.phase);
}

export function powerConfirmed(snapshot,enabled) {
 const {status}=snapshot;
 if(!snapshot.installed||!status||snapshot.preferences?.enabled!==enabled)return false;
 return enabled?engineStarted(status):status.running===false&&status.phase==='paused';
}

export function testContext(snapshot) {
 const {status,preferences,network,filtering}=snapshot;
 if(!powerConfirmed(snapshot,true))return null;
 return JSON.stringify([status.controller_pid,status.engine_generation,status.resolution_mode,status.fallback_label,
  network?.route,preferences.manage_system_dns,preferences.relay,preferences.encrypted_fallback,
  preferences.encrypted_fallback_always,preferences.zones,preferences.filtering,
  filtering?.rules,filtering?.sources]);
}

export function connectionReport(reply,translate,language) {
 const local=reply?.local,system=reply?.system_uses_app;
 const targetDomain=local?.domain||reply?.domain||'korben.info';
 const valid=local?.rcode===0&&local.result==='NOERROR'&&Array.isArray(local.addresses)&&
  local.addresses.some(address=>typeof address==='string'&&!address.includes(':')&&canonicalIP(address));
 const failure={2:'SERVFAIL',3:'NXDOMAIN',5:'REFUSED'}[local?.rcode];
 const answer=valid?translate('resolved'):failure??translate(local?.rcode===0?'noAddress':'noAnswer');
 const timing=Number.isFinite(local?.duration_ms)&&local.duration_ms>=0?
  ` · ${local.duration_ms.toLocaleString(language,{maximumFractionDigits:1})} ms`:'';
 const route=translate(system===true?'routeOK':system===false?'routeFailed':'routeUnknown');
 return {ok:valid&&system===true,text:`${targetDomain} · ${answer}${timing}\n${route}`};
}

function refusalState(snapshot, language, translate) {
 const status = snapshot.status;
 const failure = snapshot.startup_diagnostics?.last_engine_failure;
 const code = failure?.code;
 const trace = failure?.trace;
 const program = typeof status?.conflict_program === 'string' && status.conflict_program.trim() ? status.conflict_program.trim() : null;
 const dns = typeof status?.conflict_dns === 'string' && status.conflict_dns.trim() ? status.conflict_dns.trim() : null;
 const fr = language === 'fr';
 if (code === 'local_port_53_in_use') {
  const hint = program
   ? (fr
    ? `Un autre programme (${program}) gère déjà les DNS sur le port 53. Désactivez-le pour démarrer KORBEN DNS.`
    : `Another program (${program}) already manages DNS on port 53. Disable it to start KORBEN DNS.`)
   : translate('portBusyHint');
  return {title: translate('portBusy'), hint, tone: 'failure'};
 }
 if (code === 'local_dns_blocked' || (trace?.local_canary_tcp === 'access_denied' && trace.tcp_io === 'connect' && trace.tcp_listener === 'engine')) {
  const thirdParty = !!(program || dns || trace?.third_party_loopback_dns);
  const title = translate(thirdParty ? 'thirdPartyDNS' : 'localDenied');
  let hint = translate('localDeniedHint');
  if (program && dns) {
   hint = fr
    ? `Le programme ${program} (sur ${dns}) gère déjà vos DNS et bloque le port 53. Désactivez-le pour démarrer KORBEN DNS.`
    : `${program} (on ${dns}) already manages DNS and blocks port 53. Disable it to start KORBEN DNS.`;
  } else if (program) {
   hint = fr
    ? `Le programme ${program} bloque l’accès au port DNS 53. Désactivez-le pour démarrer KORBEN DNS.`
    : `${program} is blocking access to DNS port 53. Disable it to start KORBEN DNS.`;
  } else if (dns) {
   hint = fr
    ? `Un autre programme (VPN, antivirus ou filtre DNS sur ${dns}) gère déjà vos DNS et bloque le port 53. Désactivez-le pour démarrer KORBEN DNS.`
    : `Another program (VPN, antivirus or DNS filter on ${dns}) already manages DNS and blocks port 53. Disable it to start KORBEN DNS.`;
  }
  return {title, hint, tone: 'failure'};
 }
 if (code === 'port_53_blocked') {
  let hint = translate('port53BlockedHint');
  if (program && dns) {
   hint = fr
    ? `Le port DNS 53 est inaccessible : le programme ${program} (sur ${dns}) gère déjà vos DNS, ou votre fournisseur d’accès Internet bloque le port 53. Désactivez cet outil ou vérifiez votre connexion.`
    : `DNS port 53 is unreachable: ${program} (on ${dns}) already manages DNS, or your ISP blocks port 53. Disable that tool or check your connection.`;
  } else if (program) {
   hint = fr
    ? `Le port DNS 53 est bloqué par ${program} sur cet ordinateur. Désactivez-le pour démarrer KORBEN DNS.`
    : `DNS port 53 is blocked by ${program} on this computer. Disable it to start KORBEN DNS.`;
  } else if (dns) {
   hint = fr
    ? `Le port DNS 53 est inaccessible : un autre programme (sur ${dns}) gère déjà vos DNS, ou votre fournisseur d’accès Internet bloque le port 53. Désactivez-le ou vérifiez votre connexion.`
    : `DNS port 53 is unreachable: another program (on ${dns}) already manages DNS, or your ISP blocks port 53. Disable it or check your connection.`;
  }
  return {title: translate('port53Blocked'), hint, tone: 'failure'};
 }
 return null;
}

function resolverState(snapshot,pending,pollError,slowPoll,translate,language) {
 const {status,installed,preferences,network}=snapshot;
 const active=status?.running===true,health=status?.health,relay=activeRelay(status,translate),fallback=activeFallback(status);
 const message=(title,hint,tone='warning')=>({title:translate(title),hint:translate(hint),tone});
 if(pending)return pending.enabled?message('starting','pending','working'):message('stopping','stoppingHint','working');
 if(pollError)return message('uncertain','staleHint');
 if(status?.phase==='starting')return message('starting','pending','working');
 if(slowPoll)return message(status?'uncertain':'connecting','waitingForService','working');
 if(!installed)return message('off','setupHint','quiet');
 if(status?.clock_wrong&&preferences?.enabled)return message('clockWrong','clockHint','failure');
 if(!status||['unavailable','error'].includes(status.phase)){
  if(!active&&network?.route?.local_default)return message('deadLocal','deadLocalHint','failure');
  if(status?.phase==='unavailable'&&snapshot.startup_diagnostics?.service_error==='control_timeout')return message('serviceTimeout','waitingForService');
  if(status?.phase==='error'){
   const refused=refusalState(snapshot,language,translate);
   if(refused)return refused;
  }
  return status?.phase==='error'?message('engineFailed','engineFailedHint','failure'):message('unavailable','recover','failure');
 }
 if(powerConfirmed(snapshot,false))return message('off',network?.route?.local_default?'paused':'pausedNetwork','quiet');
 if(!powerConfirmed(snapshot,true))return message('uncertain','checkingHint');
 if(status?.network_dns_yielded===true||status?.resolution_mode==='network')return message('networkYielded','networkYieldedHint','warning');
 if(health?.state==='offline')return message('offline','offlineHint');
 if(['degraded','recovering'].includes(health?.state)){
  const reason=health.network_failure??health.upstream_attempt_reason;
  if(!relay&&!preferences.relay&&!fallback){
   if(reason==='AUTHORITATIVE_DNS_REFUSED')return message('authorityRefused','authorityRefusedHint','failure');
   if(reason==='AUTHORITATIVE_DNS_UNREACHABLE')return message('authorityUnreachable','authorityUnreachableHint','failure');
  }
  return message('degraded','degradedHint','failure');
 }
 if(!health?.state||health.state==='checking')return fallback
  ?{title:translate('checking'),hint:translate('fallbackStateChecking').replace('{name}',fallback),tone:'working'}
  :message('checking',relay?'checkingHint':'checkingPublicHint','working');
 if(health.state==='policy_limited')return message('limited','limitedHint');
 const age=Date.now()/1000-health.checked_at;
 if(!Number.isFinite(health.checked_at)||age<0||age>150)return message('uncertain','checkingHint');
 if(health.state==='partial')return message('partial','partialHint');
 if(health.state!=='healthy')return message('uncertain','checkingHint');
 if(preferences?.manage_system_dns!==false&&network?.route?.wireguard_conflict===true)return message('wireguardConflict','wireguardConflictHint','warning');
 if(relay)return {title:relay,hint:translate('relayActiveHint'),tone:'ready'};
 if(fallback)return {title:translate('fallbackActiveTitle').replace('{name}',fallback),hint:translate('fallbackActiveHint').replace('{name}',fallback),tone:'ready'};
 return message('on','ready','ready');
}

function currentDnsView(snapshot,pollError,translate) {
 if(pollError)return {text:translate('unverified'),copy:null};
 const servers=snapshot.network?.route?.default_servers;
 if(Array.isArray(servers)&&servers.length>0){
  const list=servers.filter(item=>typeof item==='string'&&item.trim());
  if(list.length)return {text:list.join(' · '),copy:list[0]};
 }
 if(snapshot.network?.pending)return {text:translate('inspecting'),copy:null};
 if(Array.isArray(servers))return {text:translate('noDNS'),copy:null};
 return {text:translate('unverified'),copy:null};
}

function systemSummary(snapshot,translate) {
 const route=snapshot.network?.route;
 if(typeof route?.local_default!=='boolean')return translate('unverified');
 const active=engineStarted(snapshot.status);
 if(!route.local_default&&active&&route.system_reaches_app===true){
  if(route.netbird_override)return 'KORBEN DNS (NetBird)';
  if(route.tailscale_override)return 'KORBEN DNS (Tailscale)';
  if(route.wireguard_override)return 'KORBEN DNS (WireGuard)';
  return 'KORBEN DNS (VPN)';
 }
 if(route.tailscale_override)return 'Tailscale';
 if(route.netbird_override)return 'NetBird';
 if(route.wireguard_conflict)return translate('wireguardConflictShort');
 if(route.wireguard_override)return 'WireGuard';
 if(route.local_default)return active?'KORBEN DNS':'localhost';
 return translate(route.default_servers?.length?'otherDNS':'noDNS');
}

function filterSummary(snapshot,translate,language) {
 const {preferences,filtering,status}=snapshot;
 if(!snapshot.installed||!preferences?.filtering||status?.phase==='unavailable')return translate('unverified');
 if(!preferences.filtering.enabled)return translate('idleFilters');
 if(!status?.running)return translate('pausedFilters');
 const pausedLeft=Math.max(0,(status?.filters_paused_until??filtering?.paused_until??0)-Math.floor(Date.now()/1000));
 if(pausedLeft>0)return translate('filtersPausedShort').replace('{min}',String(Math.ceil(pausedLeft/60)));
 if(filtering?.updating)return translate('updatingFilters');
 if(filtering?.sources?.some(source=>source.error))return translate('checkLists');
 if(!Number.isSafeInteger(filtering?.rules))return translate('unverified');
 return filtering.rules===1?translate('oneRule'):`${filtering.rules.toLocaleString(language)} ${translate('rulesCount')}`;
}

export function renderHome({snapshot,pending,busy,editable,slowPoll=false,pollError,error,testResult,updateInfo=null,lang,t,esc,toggle}) {
 const {status,preferences}=snapshot;
 const active=status?.running===true,waiting=!!pending||(!pollError&&(slowPoll||status?.phase==='starting'));
 const state=resolverState(snapshot,pending,pollError,slowPoll,t,lang);
 const uncertain=waiting||!!pollError;
 const locked=busy||uncertain||snapshot.installed&&snapshot.owner_matches===false;
 const sharing=preferences?.share_lan===true;
 const recovery=canRestore(snapshot)&&!waiting&&!active&&snapshot.network?.route?.local_default===true;
 const currentDns=currentDnsView(snapshot,pollError,t);
 const lan=active&&sharing&&!uncertain&&!status.sharing_error?(snapshot.lan??[]).map(item=>item.address).join(' · '):'';
 const pausedLeft=active&&preferences?.filtering?.enabled?Math.max(0,(status?.filters_paused_until??snapshot.filtering?.paused_until??0)-Math.floor(Date.now()/1000)):0;
 const dnssecCount=Array.isArray(status?.dnssec_exceptions)?status.dnssec_exceptions.length:0;
 const icon=path=>`<svg viewBox="0 0 24 24" aria-hidden="true" focusable="false">${path}</svg>`;
 const shortcut=(page,label,value,path)=>`<button class="row shortcut" data-page="${page}">${icon(path)}<span>${esc(t(label))}</span><strong>${esc(value)}</strong>${icon('<path d="m9 6 6 6-6 6"/>')}</button>`;
 const result=error||pollError||testResult?.text;
 return `<main class="home">
  <header><img class="mascot" src="mascot.svg" alt=""><div><h1>KORBEN DNS</h1><p>${esc(t('title'))}</p></div>
   <button class="icon" data-page="general" aria-label="${esc(t('settings'))}">${icon('<path d="M4 6h5m5 0h6M4 12h10m5 0h1M4 18h1m5 0h10"/><circle cx="11.5" cy="6" r="2.5"/><circle cx="16.5" cy="12" r="2.5"/><circle cx="7.5" cy="18" r="2.5"/>')}</button>
  </header>
  ${updateInfo?.available?`<div class="home-banner info" id="home-update-banner"><span><strong>${esc(t('updateAvailableBanner').replace('{version}',updateInfo.latest_version))}</strong></span><button class="primary xs" data-page="help">${esc(t('updateAvailableView'))}</button></div>`:''}
  <section class="overview ${state.tone}" aria-label="${esc(t('localEngine'))}">
   <div class="engine"><div><p class="engine-label">${esc(t('localEngine'))}</p><h2 role="status">${esc(state.title)}</h2></div>
    <button id="power" class="power ${waiting?'pending':active&&!uncertain?'on':''}" role="switch" aria-checked="${active&&!uncertain}" aria-busy="${waiting}" aria-label="${esc(uncertain?state.title:t(active?'disable':'enable'))}" ${locked?'disabled':''}>
     <span class="knob">${waiting?'<span class="spinner"></span>':icon('<path d="M18.36 5.64a9 9 0 1 1-12.72 0M12 3v9"/>')}</span>
    </button>
   </div><p class="explanation">${esc(state.hint)}</p>
   ${dnssecCount>0?`<button class="pill-btn warning" data-page="activity">⚠ ${esc(t('dnssecActivePill').replace('{n}',String(dnssecCount)))}</button>`:''}
   ${!pending&&!pollError&&!slowPoll&&preferences?.enabled&&(status?.clock_wrong||waiting)?`<button id="power-off" class="danger" ${busy?'disabled':''}>${esc(t('disable'))}</button>`:''}
   ${!preferences?.encrypted_fallback&&!preferences?.relay&&(status?.network_dns_yielded===true||(state.tone==='failure'&&(snapshot.startup_diagnostics?.last_engine_failure?.code==='port_53_blocked'||['AUTHORITATIVE_DNS_REFUSED','AUTHORITATIVE_DNS_UNREACHABLE'].includes(status?.health?.network_failure))))?`<button class="help-link" data-page="general">${esc(t('fallbackConfigureShortcut'))}</button>`:''}
   ${state.tone==='failure'?`<button class="help-link" data-page="help">${esc(t('help'))} →</button>`:''}
  </section>
  ${pausedLeft>0?`<div class="home-banner warning" id="home-pause-banner"><span><strong>${esc(t('filtersPausedBanner').replace('{min}',String(Math.ceil(pausedLeft/60))))}</strong></span><button class="xs" data-filter-pause="0" ${busy?'disabled':''}>${esc(t('filtersPausedResume'))}</button></div>`:''}
  <section class="card">
   ${shortcut('general','systemDNS',uncertain?t('unverified'):systemSummary(snapshot,t),'<circle cx="12" cy="12" r="9"/><ellipse cx="12" cy="12" rx="4" ry="9"/><path d="M3 12h18"/>')}
   ${shortcut('filters','filters',uncertain?t('unverified'):filterSummary(snapshot,t,lang),'<path d="M3 5h18M6 12h12m-9 7h6"/>')}
   ${active&&!uncertain&&preferences?.filtering?.enabled&&pausedLeft===0?`<div class="row filter-pause-row" id="home-pause-quick"><span class="caption">${icon('<circle cx="12" cy="12" r="9"/><path d="M10 9v6M14 9v6"/>')} ${esc(t('pauseFiltersQuick'))}</span><div class="inline-actions"><button class="xs" data-filter-pause="300" ${busy?'disabled':''}>5 min</button><button class="xs" data-filter-pause="900" ${busy?'disabled':''}>15 min</button><button class="xs" data-filter-pause="3600" ${busy?'disabled':''}>1 h</button></div></div>`:''}
   <div class="row"><div class="details"><span class="caption">${esc(t('currentDNS'))}</span><code>${esc(currentDns.text)}</code></div>
    ${currentDns.copy?`<button class="icon" id="copy-local" data-copy="${esc(currentDns.copy)}" aria-label="${esc(t('copy'))} ${esc(currentDns.copy)}">${icon('<rect x="8" y="8" width="12" height="13" rx="2"/><path d="M15 8V5a2 2 0 0 0-2-2H5a2 2 0 0 0-2 2v9a2 2 0 0 0 2 2h3"/>')}</button>`:''}
   </div>
   <div class="row"><span>${esc(t('share'))}</span>${toggle('share',sharing,t('share'),uncertain||!editable)}</div>
   ${active&&sharing&&!uncertain?`<div class="row"><div class="details"><span class="caption">${esc(t(status.sharing_error?'sharingError':lan?'lanSetup':snapshot.network?.pending?'inspecting':snapshot.network?.error?'unverified':'noLan'))}</span>${lan?`<code>${esc(lan)}</code>`:''}</div></div>`:''}
  </section>
  <p class="result ${error||pollError||testResult?.ok===false?'bad':testResult?.ok&&state.tone==='ready'?'good':''}" role="status">${esc(result)}</p>
  <footer><button id="test" class="primary" ${!powerConfirmed(snapshot,true)||locked||testResult?.pending?'disabled':''}>${esc(t('test'))}</button>
   <button id="quit" class="subtle" ${busy||pending?'disabled':''}>${esc(t('quit'))}</button></footer>
  ${recovery?`<button id="restore" class="subtle" ${busy?'disabled':''}>${esc(t('restoreNetwork'))}</button>`:canRestore(snapshot)?`<p class="caption">${esc(t('quitOptions'))}</p>`:''}
  <p class="home-credit"><span>${esc(t('madeWithLovePrefix'))}</span><button id="home-site" class="credit-site" data-open-support="site">Korben</button>·<button id="home-support" class="credit-link" data-open-support="patreon">${esc(t('supportMe'))}</button></p>
 </main>`;
}
