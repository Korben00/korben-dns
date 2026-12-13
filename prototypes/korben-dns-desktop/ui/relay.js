import {canonicalIP} from './domain.js';

export const relayStrings = {
  relaySection:['DNS transport','Transport DNS'],
  relayMode:['Transport mode','Mode de transport'],
  relayDirect:['Direct resolution','Résolution directe'],
  relayHTTPS:['HTTPS relay','Relais HTTPS'],
  relayOfficial:['Official relay','Relais officiel'],
  relayCustom:['Custom relay','Relais personnalisé'],
  relayUnavailable:['The official relay is not available yet.','Le relais officiel n’est pas encore disponible.'],
  relayUpgrade:['Update the service to configure an HTTPS relay.','Mettez à jour le service pour configurer un relais HTTPS.'],
  relayURL:['Relay base URL','URL de base du relais'],
  relayIP:['Relay IP address','Adresse IP du relais'],
  relayIPHelp:['Enter the relay IP when the URL uses a hostname, so the relay remains reachable when direct DNS fails. /v1/query is appended to the base URL.','Indiquez l’IP du relais si l’URL contient un nom. Elle permet de joindre le serveur même quand le DNS direct ne répond pas. /v1/query est ajouté à l’URL de base.'],
  relayInvalid:['Use an HTTPS URL without credentials, query parameters, or a fragment, and a valid IPv4 or IPv6 address.','Utilisez une URL HTTPS sans identifiants, paramètres ni fragment, et une adresse IPv4 ou IPv6 valide.'],
  relayHelp:['This computer resolves names and validates DNSSEC. The relay transports public queries and can read them. DNS fallback is disabled in this mode.','Votre ordinateur résout et vérifie les réponses DNSSEC. Le relais transporte les requêtes publiques et peut les lire. Le secours DNS n’est pas utilisé dans ce mode.'],
  relayApply:['Apply transport','Appliquer le transport'],
  relayInUse:['In use now','Utilisé actuellement'],
  relayActiveHint:['Resolution and DNSSEC validation stay on this computer. Public queries travel over the HTTPS relay.','La résolution et la vérification DNSSEC restent sur cet ordinateur. Les requêtes publiques passent par le relais HTTPS.'],
  relayRoot:['Unavailable · root servers reached through the relay','Indisponible · serveurs racine joints via le relais'],
};

export function relayDraft(saved) {
  return {
    mode:saved?.mode==='official'?'official':saved?.mode==='custom'?'custom':'direct',
    url:saved?.url??'',
    bootstrap_ip:saved?.bootstrap_ip??'',
  };
}

function relayIP(value) {
  const ip=canonicalIP(value);
  if(!ip||ip==='::1'||/^(?:0\.|127\.|169\.254\.|fe[89ab][0-9a-f]:)/.test(ip)) return null;
  if(ip.startsWith('::ffff:')) {
    const words=ip.slice(7).split(':').map(word=>parseInt(word,16));
    if(words.length!==2||!relayIP(words.flatMap(word=>[word>>8,word&255]).join('.'))) return null;
  }
  return ip;
}

function relayURL(text) {
  const value=text.trim();
  // URL() normalizes ambiguous IPv4 forms and path traversal. Reject those
  // forms before parsing so the UI and the service agree on the destination.
  if(value.length>350||/[^\x21-\x7e]|[?#@%\\]/.test(value)) return null;
  const m=/^https:\/\/(\[[^\]]+\]|[^:/]+)(?::([0-9]+))?\/?$/.exec(value);
  if(!m||m[2]&&(+m[2]<1||+m[2]>65535)) return null;
  try {
    const parsed=new URL(value);
    if(!parsed.hostname||parsed.pathname.includes('%')) return null;
    const hostname=m[1].replace(/^\[|\]$/g,'');
    const numeric=/^[0-9.]+$/.test(parsed.hostname)||m[1].startsWith('[');
    if(numeric&&!relayIP(hostname)||/(^|\.)localhost$/i.test(hostname)) return null;
    if(!numeric&&(hostname.length>253||!hostname.split('.').every(
      l=>l.length<=63&&/^[a-z\d](?:[a-z\d-]*[a-z\d])?$/i.test(l)))) return null;
    return {url:value,numeric};
  } catch { return null; }
}

export function relaySelection(draft, officialAvailable) {
  if(draft.mode==='direct') return {valid:true,value:null};
  if(draft.mode==='official') return {valid:officialAvailable===true,value:{mode:'official'}};
  if(draft.mode!=='custom') return {valid:false};
  const target=relayURL(draft.url);
  const address=draft.bootstrap_ip.trim();
  const ip=address?relayIP(address):null;
  if(!target||(address&&!ip)||(!target.numeric&&!ip)) return {valid:false};
  return {valid:true,value:{mode:'custom',url:target.url,...(ip?{bootstrap_ip:ip}:{})}};
}

export function sameRelay(first, second) {
  return first?.mode===second?.mode&&first?.url===second?.url&&
    (first?.bootstrap_ip??null)===(second?.bootstrap_ip??null);
}

export function replaceRelay(preferences, relay) {
  const result={...preferences};
  if(relay===null) delete result.relay;
  else result.relay=relay;
  return result;
}

export function activeRelay(status, t) {
  if(status?.running!==true||status.resolution_mode!=='relay') return null;
  return t(status.fallback_label==='Relais officiel'?'relayOfficial':
    status.fallback_label==='Relais personnalisé'?'relayCustom':'relayHTTPS');
}
