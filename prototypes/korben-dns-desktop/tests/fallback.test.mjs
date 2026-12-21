import assert from 'node:assert/strict';
import test from 'node:test';
import {
  fallbackStrings,
  presetTitle,
  sameUpstream,
  fallbackSelectionValue,
  customDraftFrom,
  validateCustomUpstream,
  replaceFallback,
  activeFallback,
  fallbackNotice,
} from '../ui/fallback.js';
import {homeStrings, renderHome, connectionReport} from '../ui/home.js';

const PRESETS = [
  {label: 'Quad9', tls_name: 'dns10.quad9.net', addresses: ['9.9.9.10', '149.112.112.10'], port: 853, country: 'CH', client_subnet: false},
  {label: 'DNS4EU', tls_name: 'unfiltered.joindns4.eu', addresses: ['86.54.11.100', '86.54.11.200'], port: 853, country: 'EU', client_subnet: false},
  {label: 'Cloudflare', tls_name: 'cloudflare-dns.com', addresses: ['1.1.1.1', '1.0.0.1'], port: 853, country: 'US', client_subnet: false},
  {label: 'Google', tls_name: 'dns.google', addresses: ['8.8.8.8', '8.8.4.4'], port: 853, country: 'US', client_subnet: true},
];

const tFr = key => (fallbackStrings[key] ?? homeStrings[key])?.[1] ?? key;
const tEn = key => (fallbackStrings[key] ?? homeStrings[key])?.[0] ?? key;

test('presetTitle shows country and EDNS Client Subnet warning for Google', () => {
  assert.equal(presetTitle(PRESETS[0], tFr), 'Quad9 (CH)');
  assert.equal(presetTitle(PRESETS[3], tFr), 'Google (US, IP partielle transmise)');
  assert.equal(presetTitle(PRESETS[3], tEn), 'Google (US, partial IP shared)');
});

test('validateCustomUpstream accepts valid DoT servers and rejects invalid or local ones', () => {
  const valid = validateCustomUpstream({
    label: 'Maison',
    tls_name: 'DNS.Example.Org.',
    addresses: '192.0.2.10, 2001:db8::10',
    port: '853',
  });
  assert.equal(valid.valid, true);
  assert.deepEqual(valid.value, {
    label: 'Maison',
    tls_name: 'dns.example.org',
    addresses: ['192.0.2.10', '2001:db8::10'],
    port: 853,
    country: '',
    client_subnet: false,
  });

  // Blank label falls back to tls_name.
  const noLabel = validateCustomUpstream({label: '', tls_name: 'dns.example.org', addresses: '192.0.2.10', port: '8853'});
  assert.equal(noLabel.valid, true);
  assert.equal(noLabel.value.label, 'dns.example.org');
  assert.equal(noLabel.value.port, 8853);

  // Reject port 53, 0, 65536, non-numeric, numeric TLD, loopback/link-local, duplicates, >4 IPs.
  for (const bad of [
    {label: 'X', tls_name: '1.1.1.1', addresses: '1.1.1.1', port: '853'},
    {label: 'X', tls_name: 'localhost', addresses: '9.9.9.10', port: '853'},
    {label: 'X', tls_name: 'dns.example.org', addresses: '127.0.0.1', port: '853'},
    {label: 'X', tls_name: 'dns.example.org', addresses: '::1', port: '853'},
    {label: 'X', tls_name: 'dns.example.org', addresses: '::ffff:127.0.0.1', port: '853'},
    {label: 'X', tls_name: 'dns.example.org', addresses: '169.254.1.1', port: '853'},
    {label: 'X', tls_name: 'dns.example.org', addresses: 'fe80::1', port: '853'},
    {label: 'X', tls_name: 'dns.example.org', addresses: '9.9.9.10, 9.9.9.10', port: '853'},
    {label: 'X', tls_name: 'dns.example.org', addresses: '1.1.1.1, 1.0.0.1, 8.8.8.8, 8.8.4.4, 9.9.9.10', port: '853'},
    {label: 'X', tls_name: 'dns.example.org', addresses: '9.9.9.10', port: '53'},
    {label: 'X', tls_name: 'dns.example.org', addresses: '9.9.9.10', port: '0'},
    {label: 'X', tls_name: 'dns.example.org', addresses: '9.9.9.10', port: '65536'},
    {label: 'A\u202ebad', tls_name: 'dns.example.org', addresses: '9.9.9.10', port: '853'},
  ]) {
    assert.equal(validateCustomUpstream(bad).valid, false, JSON.stringify(bad));
  }
});

test('selection, custom draft and replaceFallback keep preferences coherent', () => {
  assert.equal(fallbackSelectionValue(null, PRESETS), 'none');
  assert.equal(fallbackSelectionValue(PRESETS[0], PRESETS), 'dns10.quad9.net');
  const custom = {label: 'Perso', tls_name: 'dns.perso.test', addresses: ['192.0.2.5'], port: 853, country: '', client_subnet: false};
  assert.equal(fallbackSelectionValue(custom, PRESETS), 'custom');
  assert.deepEqual(customDraftFrom(custom, PRESETS), {label: 'Perso', tls_name: 'dns.perso.test', addresses: '192.0.2.5', port: '853'});
  assert.equal(sameUpstream(PRESETS[0], {...PRESETS[0]}), true);
  assert.equal(sameUpstream(PRESETS[0], PRESETS[2]), false);

  const base = {enabled: true, share_lan: false};
  const withFallback = replaceFallback(base, PRESETS[0], true);
  assert.deepEqual(withFallback.encrypted_fallback, PRESETS[0]);
  assert.equal(withFallback.encrypted_fallback_always, true);
  const cleared = replaceFallback(withFallback, null, true);
  assert.equal('encrypted_fallback' in cleared, false);
  assert.equal(cleared.encrypted_fallback_always, false);
});

test('activeFallback and fallbackNotice reflect runtime state and pause under relay', () => {
  assert.equal(activeFallback({running: true, resolution_mode: 'encrypted', fallback_label: 'Quad9'}), 'Quad9');
  assert.equal(activeFallback({running: true, resolution_mode: 'direct', fallback_label: 'Quad9'}), null);
  assert.equal(activeFallback({running: false, resolution_mode: 'encrypted', fallback_label: 'Quad9'}), null);

  const prefs = {encrypted_fallback: PRESETS[0], encrypted_fallback_always: false};
  const standby = fallbackNotice({running: true, fallback_state: 'standby'}, prefs, tFr);
  assert.equal(standby?.tone, 'info');
  assert.match(standby?.text, /En veille.*Quad9/);

  const retry = fallbackNotice({running: true, fallback_state: 'retry_wait'}, prefs, tEn);
  assert.equal(retry?.tone, 'warning');
  assert.match(retry?.text, /Quad9/);

  assert.equal(fallbackNotice({running: true, fallback_state: 'standby'}, {...prefs, relay: {mode: 'official'}}, tFr), null);
});

test('home renders active encrypted fallback and offers shortcut when port 53 is blocked', () => {
  const esc = s => String(s ?? '');
  const toggle = id => `<button id="${id}"></button>`;
  const encryptedHtml = renderHome({
    snapshot: {
      installed: true,
      owner_matches: true,
      preferences: {enabled: true, encrypted_fallback: PRESETS[0], encrypted_fallback_always: true, filtering: {enabled: false}},
      status: {
        running: true,
        phase: 'recursive_local_root',
        resolution_mode: 'encrypted',
        fallback_label: 'Quad9',
        health: {state: 'healthy', checked_at: Math.floor(Date.now() / 1000)},
      },
      network: {route: {local_default: true, default_servers: ['127.0.0.1']}},
    },
    pending: null,
    busy: false,
    editable: true,
    pollError: '',
    error: '',
    testResult: null,
    lang: 'fr',
    t: tFr,
    esc,
    toggle,
  });
  assert.match(encryptedHtml, /Via Quad9/);
  assert.match(encryptedHtml, /DNS over TLS/);

  const blockedHtml = renderHome({
    snapshot: {
      installed: true,
      owner_matches: true,
      preferences: {enabled: false, filtering: {enabled: false}},
      status: {running: false, phase: 'error', message: 'Direct DNS access on port 53 is blocked or unreachable'},
      startup_diagnostics: {last_engine_failure: {code: 'port_53_blocked'}},
      network: {route: {local_default: false, default_servers: ['192.168.1.1']}},
    },
    pending: null,
    busy: false,
    editable: true,
    pollError: '',
    error: '',
    testResult: null,
    lang: 'fr',
    t: tFr,
    esc,
    toggle,
  });
  assert.match(blockedHtml, /Configurer un DNS de secours/);

  const yieldedHtml = renderHome({
    snapshot: {
      installed: true,
      owner_matches: true,
      preferences: {enabled: true, filtering: {enabled: false}},
      status: {
        running: true,
        phase: 'recursive_local_root',
        resolution_mode: 'network',
        network_dns_yielded: true,
        health: {state: 'degraded', checked_at: Math.floor(Date.now() / 1000)},
      },
      network: {route: {local_default: false, default_servers: ['192.168.1.1']}},
    },
    pending: null,
    busy: false,
    editable: true,
    pollError: '',
    error: '',
    testResult: null,
    lang: 'fr',
    t: tFr,
    esc,
    toggle,
  });
  assert.match(yieldedHtml, /DNS du réseau/);
  assert.match(yieldedHtml, /Configurer un DNS de secours/);

  const customReport = connectionReport(
    {domain: 'example.org', local: {domain: 'example.org', rcode: 0, result: 'NOERROR', addresses: ['93.184.216.34'], duration_ms: 4.2}, system_uses_app: true},
    tFr,
    'fr',
  );
  assert.equal(customReport.ok, true);
  assert.match(customReport.text, /^example\.org · /);
});
