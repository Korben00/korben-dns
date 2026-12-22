import assert from 'node:assert/strict';
import test from 'node:test';
import {setImmediate as settle} from 'node:timers/promises';

async function desktop(context, overrides = {}) {
  const events = {}, calls = [];
  let html = '';
  const app = {setAttribute() {}, querySelector() {}, querySelectorAll() { return []; }, set innerHTML(v) { html = v; }};
  const toast = {textContent: '', classList: {add() {}, remove() {}}};
  const dialog = {open: false, showModal() { this.open = true; }, close() { this.open = false; this.onclose?.(); }, querySelector() {}, querySelectorAll() { return []; }, addEventListener() {}, removeEventListener() {}, setAttribute() {}, removeAttribute() {}};
  const elements = {'#dialog': dialog, '#toast': toast};
  const now = Math.floor(Date.now() / 1000);
  const service = {
    installed: true,
    owner_matches: true,
    language: 'fr',
    platform: 'linux',
    app_version: '0.8.34',
    autostart: true,
    startup_dns: true,
    window_at_login: false,
    auto_check_updates: false,
    current_network_id: '192.168.1.0/24',
    status: {
      running: true,
      phase: 'recursive_local_root',
      resolution_mode: 'direct',
      controller_pid: 100,
      engine_generation: 1,
      health: {state: 'healthy', checked_at: now},
      filters_paused_until: 0,
      dnssec_exceptions: [],
    },
    preferences: {
      enabled: true,
      share_lan: false,
      manage_system_dns: true,
      activity_until: now + 200,
      zones: [],
      private_domains: [],
      forward_zones: [],
      filtering: {enabled: true, sources: [], allow: [], block: []},
    },
    network: {route: {local_default: true, default_servers: ['127.0.0.1']}},
    lan: [],
    activity: [],
    filtering: {updating: false, sources: [], rules: 42, paused_until: 0},
    ...overrides,
  };
  const handlers = {snapshot: () => structuredClone(service)};
  const invoke = async (name, args) => { calls.push([name, args]); return handlers[name]?.(args); };
  const document = {documentElement: {}, querySelector: s => elements[s] ?? app, getElementById: () => null, addEventListener: (n, h) => { events[n] = h; }};
  globalThis.document = document;
  globalThis.window = {__TAURI__: {core: {invoke}, event: {listen: (n, h) => { events[n] = h; }}}};
  context.after(() => { delete globalThis.window; delete globalThis.document; });
  context.mock.method(globalThis, 'setInterval', () => 1);
  context.mock.method(globalThis, 'setTimeout', () => 1);
  context.mock.method(globalThis, 'clearTimeout', () => {});
  await import(`../ui/app.js?ten_ideas=${encodeURIComponent(context.name)}`);
  await settle();
  const click = (id, dataset = {}) => events.click({target: {closest: () => ({id, dataset, disabled: false})}, preventDefault() {}});
  return {service, handlers, calls, click, get html() { return html; }};
}

test('home renders signed update banner, filter pause banner with resume, and active DNSSEC pill', async context => {
  const now = Math.floor(Date.now() / 1000);
  const ui = await desktop(context, {
    auto_check_updates: true,
    status: {
      running: true,
      phase: 'recursive_local_root',
      resolution_mode: 'direct',
      controller_pid: 100,
      engine_generation: 1,
      health: {state: 'healthy', checked_at: now},
      filters_paused_until: now + 720,
      dnssec_exceptions: [{domain: 'impots-local.example', expires_at: now + 840}],
    },
    filtering: {updating: false, sources: [], rules: 42, paused_until: now + 720},
  });
  ui.handlers.check_updates = () => ({
    current_version: '0.8.34',
    latest_version: '0.8.35',
    available: true,
    released_at: '2026-12-23',
    url: 'https://dns.korben.info/',
    releases_url: 'https://dns.korben.info/versions/',
    notes_fr: ['Nouvelle version'],
    notes_en: ['New release'],
    checked_at: now,
  });
  ui.handlers.pause_filters = ({seconds}) => {
    ui.service.status.filters_paused_until = seconds ? now + seconds : 0;
    ui.service.filtering.paused_until = ui.service.status.filters_paused_until;
    return structuredClone(ui.service);
  };
  await ui.click('', {page: 'help'});
  await settle();
  await ui.click('check-updates');
  await settle();
  await ui.click('', {page: 'home'});
  await settle();
  assert.match(ui.html, /Version 0\.8\.35 disponible/);
  assert.match(ui.html, /Filtres en pause/);
  assert.match(ui.html, /1 exception\(s\) DNSSEC active\(s\)/);
  await ui.click('', {filterPause: '0'});
  await settle();
  assert.ok(ui.calls.some(([n, a]) => n === 'pause_filters' && a.seconds === 0));
  assert.doesNotMatch(ui.html, /home-pause-banner/);
  assert.match(ui.html, /home-pause-quick/);
  assert.match(ui.html, /Pause filtres/);
  await ui.click('', {filterPause: '300'});
  await settle();
  assert.ok(ui.calls.some(([n, a]) => n === 'pause_filters' && a.seconds === 300));
  assert.match(ui.html, /home-pause-banner/);
  assert.doesNotMatch(ui.html, /home-pause-quick/);
});

test('activity keeps newest first, filters blocked/failed, exposes CNAME alias and flush action', async context => {
  const now = Math.floor(Date.now() / 1000);
  const ui = await desktop(context, {
    activity: [
      {at: now - 2, client: '127.0.0.1', domain: 'newest.example', kind: 'A', result: 'NXDOMAIN', duration_ms: 12, source: 'recursive', blocked_by: 'AdGuard DNS', blocked_alias: 'track.adnet.example'},
      {at: now - 10, client: '127.0.0.1', domain: 'broken.example', kind: 'A', result: 'SERVFAIL', duration_ms: 60, source: 'recursive', blocked_by: null},
      {at: now - 30, client: '127.0.0.1', domain: 'oldest.example', kind: 'A', result: 'NOERROR', duration_ms: 0.5, source: 'cache_or_local', blocked_by: null},
    ],
  });
  ui.handlers.flush_domain = () => ({});
  await ui.click('', {page: 'activity'});
  await settle();
  assert.ok(ui.html.indexOf('newest.example') < ui.html.indexOf('oldest.example'), 'newest entry must appear first');
  assert.match(ui.html, /track\.adnet\.example/);
  assert.match(ui.html, /AdGuard DNS/);
  assert.match(ui.html, /Débloquer l’alias/);
  assert.match(ui.html, /Autoriser sans DNSSEC \(15 min\)/);

  await ui.click('', {activityFilter: 'blocked'});
  await settle();
  assert.match(ui.html, /newest\.example/);
  assert.doesNotMatch(ui.html, /oldest\.example/);

  await ui.click('', {activityFilter: 'failed'});
  await settle();
  assert.match(ui.html, /broken\.example/);
  assert.doesNotMatch(ui.html, /newest\.example/);

  await ui.click('', {actFlush: 'broken.example'});
  await settle();
  assert.ok(ui.calls.some(([n, a]) => n === 'flush_domain' && a.domain === 'broken.example'));
});

test('domains page renders network-scoped forward zones and anti-rebinding exceptions', async context => {
  const ui = await desktop(context, {
    current_network_id: '192.168.1.0/24',
    preferences: {
      enabled: true,
      share_lan: false,
      manage_system_dns: true,
      activity_until: 0,
      zones: [],
      private_domains: ['plex.direct'],
      forward_zones: [
        {domain: 'intra.boite.fr', servers: ['10.8.0.1'], network_id: '192.168.1.0/24'},
        {domain: 'fritz.box', servers: ['192.168.178.1'], network_id: '192.168.178.0/24'},
      ],
      filtering: {enabled: false, sources: [], allow: [], block: []},
    },
  });
  const saved = [];
  ui.handlers.configure = ({preferences}) => {
    saved.push(preferences);
    ui.service.preferences = preferences;
    return structuredClone(ui.service);
  };
  await ui.click('', {page: 'domains'});
  await settle();
  assert.match(ui.html, /intra\.boite\.fr/);
  assert.match(ui.html, /Actif sur ce réseau/);
  assert.match(ui.html, /fritz\.box/);
  assert.match(ui.html, /En veille \(autre réseau\)/);
  assert.match(ui.html, /plex\.direct/);

  await ui.click('', {removeRebinding: '0'});
  await settle();
  assert.deepEqual(saved.at(-1).private_domains, []);
});

test('stale previous_error is hidden when healthy and NetBird forwarding hides otherDnsWarning', async context => {
  const ui = await desktop(context, {
    previous_error: {at: 100, message: 'Component timed out: unbound-control'},
    network: {
      lan: [],
      route: {
        local_default: false,
        tailscale_override: false,
        wireguard_override: true,
        wireguard_conflict: false,
        netbird_override: true,
        system_reaches_app: true,
        default_servers: ['127.0.0.153'],
      },
    },
  });
  assert.match(ui.html, /KORBEN DNS \(NetBird\)/);
  await ui.click('', {page: 'general'});
  await settle();
  assert.doesNotMatch(ui.html, /un autre serveur DNS/);
  assert.doesNotMatch(ui.html, /repair-system-dns/);
  assert.match(ui.html, /NetBird gère le DNS système et relaie bien vos requêtes vers KORBEN DNS/);

  await ui.click('', {page: 'help'});
  await settle();
  assert.doesNotMatch(ui.html, /Component timed out: unbound-control/);
});

test('NetBird without forwarding shows NetBird summary and cohabitation tip', async context => {
  const ui = await desktop(context, {
    network: {
      lan: [],
      route: {
        local_default: false,
        tailscale_override: false,
        wireguard_override: true,
        wireguard_conflict: false,
        netbird_override: true,
        system_reaches_app: false,
        default_servers: ['127.0.0.153'],
      },
    },
  });
  assert.match(ui.html, /NetBird/);
  assert.doesNotMatch(ui.html, /KORBEN DNS \(NetBird\)/);
  await ui.click('', {page: 'general'});
  await settle();
  assert.match(ui.html, /un autre serveur DNS/);
  assert.match(ui.html, /netbird down/);
});
