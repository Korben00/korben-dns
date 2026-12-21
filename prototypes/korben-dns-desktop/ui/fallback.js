import {canonicalIP} from './domain.js';

export const fallbackStrings = {
  fallbackSection: ['Fallback DNS', 'DNS de secours'],
  fallbackIntro: [
    'This computer normally resolves names on its own. Choose an encrypted fallback DNS (DNS over TLS) if the network blocks direct resolution, or use it right away with the option below.',
    'Cet ordinateur résout normalement les noms lui-même. Choisissez un DNS de secours chiffré (DNS over TLS) si le réseau empêche la résolution directe, ou utilisez-le dès maintenant avec l’option ci-dessous.',
  ],
  fallbackPausedByRelay: [
    'Fallback DNS is paused while the HTTPS relay is selected. Your settings are kept.',
    'Le secours DNS est en pause tant que le relais est sélectionné. Vos réglages sont conservés.',
  ],
  fallbackMode: ['DNS to use', 'DNS à utiliser'],
  fallbackNone: ['None (direct resolution only)', 'Aucun (résolution directe uniquement)'],
  fallbackCustom: ['Custom server…', 'Serveur personnel…'],
  fallbackAlways: ['Use this DNS right now', 'Utiliser ce DNS dès maintenant'],
  fallbackAlwaysHelp: [
    'Sends public website names to the chosen provider, even when direct resolution works. Filtering and DNSSEC validation stay on this computer.',
    'Envoie les noms des sites publics au fournisseur choisi, même si la résolution directe fonctionne. Le filtrage et la vérification DNSSEC restent sur cet ordinateur.',
  ],
  fallbackPrivacyChosen: [
    'When this fallback is used, your queries are encrypted (DNS over TLS) to {name}. This provider sees the requested names; filtering and DNSSEC validation stay on this computer.',
    'Si ce secours est utilisé, vos requêtes sont chiffrées (DNS over TLS) vers {name}. Ce fournisseur verra les noms demandés ; le filtrage et la vérification DNSSEC resteront sur cet ordinateur.',
  ],
  fallbackPrivacyNone: [
    'Without a fallback DNS, KORBEN DNS only uses direct recursive resolution on port 53.',
    'Sans DNS de secours, KORBEN DNS utilise uniquement la résolution récursive directe sur le port 53.',
  ],
  fallbackInUse: ['In use now', 'Utilisé actuellement'],
  fallbackInUseDirect: ['Direct resolution', 'Résolution directe'],
  fallbackInUseEncrypted: ['Encrypted DNS: {name}', 'DNS chiffré : {name}'],
  fallbackInUseNetwork: ['Network DNS', 'DNS du réseau'],
  fallbackClientSubnet: [
    '{name} forwards part of your IP address to the DNS servers of the websites you visit (EDNS Client Subnet).',
    '{name} transmet une partie de votre adresse IP aux serveurs DNS des sites que vous visitez (EDNS Client Subnet).',
  ],
  fallbackClientSubnetTag: ['partial IP shared', 'IP partielle transmise'],
  fallbackSingleServerNote: [
    'Only the chosen server is tried. If the encrypted connection fails, KORBEN DNS retries automatically and shows the DNS actually in use.',
    'Seul le serveur choisi est essayé. Si la connexion chiffrée échoue, KORBEN DNS le réessaie automatiquement et indique le DNS réellement utilisé.',
  ],
  fallbackCustomLabel: ['Display name', 'Nom affiché'],
  fallbackCustomHost: ['Server TLS hostname (e.g. dns.example.org)', 'Nom TLS du serveur (ex. dns.exemple.org)'],
  fallbackCustomAddresses: ['IP addresses, separated by commas', 'Adresses IP, séparées par des virgules'],
  fallbackCustomPort: ['DoT port', 'Port DoT'],
  fallbackCustomCertNote: [
    'The server certificate must be issued by a trusted public certificate authority, such as Let’s Encrypt.',
    'Le certificat du serveur doit être émis par une autorité publique reconnue, par exemple Let’s Encrypt.',
  ],
  fallbackCustomApply: ['Use this server', 'Utiliser ce serveur'],
  fallbackCustomInvalid: [
    'Enter a display name (1–40 chars), a valid TLS hostname, 1 to 4 IPv4/IPv6 addresses (no localhost), and a DoT port (default 853).',
    'Indiquez un nom affiché (1 à 40 caractères), un nom TLS valide, 1 à 4 adresses IPv4/IPv6 (sans localhost) et un port DoT valide (853 par défaut).',
  ],
  fallbackActiveTitle: ['Via {name}', 'Via {name}'],
  fallbackActiveHint: [
    'Encrypted queries (DNS over TLS) to {name}. Filtering and DNSSEC validation stay on this computer.',
    'Requêtes chiffrées (DNS over TLS) vers {name}. Le filtrage et la vérification DNSSEC restent sur cet ordinateur.',
  ],
  fallbackStateStandby: [
    'Standby: direct resolution is working. {name} will take over automatically if port 53 is blocked.',
    'En veille : la résolution directe fonctionne. {name} prendra le relais automatiquement si le port 53 est bloqué.',
  ],
  fallbackStateChecking: [
    'Checking encrypted resolution through {name}…',
    'Vérification de la résolution chiffrée via {name}…',
  ],
  fallbackStateRetry: [
    'Could not apply or reach {name}. Retrying automatically…',
    'Impossible d’appliquer ou de joindre {name}. Nouvelle tentative automatique…',
  ],
  fallbackConfigureShortcut: ['Configure fallback DNS →', 'Configurer un DNS de secours →'],
};

export function presetTitle(preset, t) {
  const details = [];
  if (preset.country) details.push(preset.country);
  if (preset.client_subnet) details.push(t('fallbackClientSubnetTag'));
  return details.length ? `${preset.label} (${details.join(', ')})` : preset.label;
}

export function sameUpstream(first, second) {
  if (!first && !second) return true;
  if (!first || !second) return false;
  return first.label === second.label
    && first.tls_name === second.tls_name
    && (first.port ?? 853) === (second.port ?? 853)
    && (first.country ?? '') === (second.country ?? '')
    && !!first.client_subnet === !!second.client_subnet
    && Array.isArray(first.addresses) && Array.isArray(second.addresses)
    && first.addresses.length === second.addresses.length
    && first.addresses.every((ip, index) => ip === second.addresses[index]);
}

export function fallbackSelectionValue(saved, presets) {
  if (!saved) return 'none';
  const match = (presets ?? []).find(preset => sameUpstream(preset, saved));
  return match ? match.tls_name : 'custom';
}

export function customDraftFrom(saved, presets) {
  const isCustom = saved && fallbackSelectionValue(saved, presets) === 'custom';
  if (!isCustom) return {label: '', tls_name: '', addresses: '', port: '853'};
  return {
    label: saved.label ?? '',
    tls_name: saved.tls_name ?? '',
    addresses: Array.isArray(saved.addresses) ? saved.addresses.join(', ') : '',
    port: String(saved.port ?? 853),
  };
}

function isUnusableFallbackIP(ip) {
  if (ip === '::' || ip === '::1') return true;
  if (/^(?:0\.|127\.|169\.254\.|22[4-9]\.|23\d\.|255\.255\.255\.255$)/.test(ip)) return true;
  if (/^(?:fe[89ab][0-9a-f]:|ff[0-9a-f]{2}:)/.test(ip)) return true;
  if (ip.startsWith('::ffff:')) {
    const words = ip.slice(7).split(':').map(word => parseInt(word, 16));
    if (words.length !== 2) return true;
    const mapped = words.flatMap(word => [word >> 8, word & 255]).join('.');
    return isUnusableFallbackIP(mapped);
  }
  return false;
}

function validTlsHostname(raw) {
  const name = raw.trim().toLowerCase().replace(/\.$/, '');
  if (!name || name.length > 253 || !name.includes('.')) return null;
  const labels = name.split('.');
  if (!labels.every(l => l.length >= 1 && l.length <= 63 && /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(l))) {
    return null;
  }
  if (/^\d+$/.test(labels[labels.length - 1])) return null;
  return name;
}

export function validateCustomUpstream(draft) {
  const tls_name = validTlsHostname(draft.tls_name ?? '');
  if (!tls_name) return {valid: false};
  const label = (draft.label ?? '').trim() || tls_name;
  if (!label || [...label].length > 40 || /[\x00-\x1f\x7f\u00ad\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]/.test(label)) {
    return {valid: false};
  }
  const rawList = String(draft.addresses ?? '').split(/[\s,;]+/).filter(Boolean);
  if (rawList.length === 0 || rawList.length > 4) return {valid: false};
  const addresses = [];
  const seen = new Set();
  for (const item of rawList) {
    const ip = canonicalIP(item);
    if (!ip || isUnusableFallbackIP(ip) || seen.has(ip)) return {valid: false};
    seen.add(ip);
    addresses.push(ip);
  }
  const portText = String(draft.port ?? '853').trim();
  if (!/^\d+$/.test(portText)) return {valid: false};
  const port = Number(portText);
  if (!Number.isInteger(port) || port < 1 || port > 65535 || port === 53) return {valid: false};
  return {
    valid: true,
    value: {label, tls_name, addresses, port, country: '', client_subnet: false},
  };
}

export function replaceFallback(preferences, upstream, always = false) {
  const result = {...preferences};
  if (upstream === null) {
    delete result.encrypted_fallback;
    result.encrypted_fallback_always = false;
  } else {
    result.encrypted_fallback = upstream;
    result.encrypted_fallback_always = !!always;
  }
  return result;
}

export function activeFallback(status) {
  if (status?.running !== true || status.resolution_mode !== 'encrypted') return null;
  return typeof status.fallback_label === 'string' && status.fallback_label.trim()
    ? status.fallback_label.trim()
    : null;
}

export function fallbackNotice(status, preferences, t) {
  const chosen = preferences?.encrypted_fallback;
  if (!chosen || preferences?.relay || status?.running !== true) return null;
  const state = status.fallback_state;
  const label = chosen.label;
  if (state === 'standby') {
    return {tone: 'info', text: t('fallbackStateStandby').replace('{name}', label)};
  }
  if (state === 'forced_checking' || state === 'requested') {
    return {tone: 'info', text: t('fallbackStateChecking').replace('{name}', label)};
  }
  if (state === 'retry_wait' || state === 'transition_failed') {
    return {tone: 'warning', text: t('fallbackStateRetry').replace('{name}', label)};
  }
  return null;
}
