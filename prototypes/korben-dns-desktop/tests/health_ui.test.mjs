import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';
import {relayStrings} from '../ui/relay.js';
import {filterStrings} from '../ui/filtering.js';
import {connectionReport,homeStrings,powerConfirmed,renderHome,testContext} from '../ui/home.js';

// Exercise the shipped home renderer, without a browser or a system service.
// In particular, a working loopback listener must not promise public recursion.
const source = readFileSync(new URL('../ui/app.js', import.meta.url), 'utf8');
const dictionaryStart = source.indexOf('const dictionary=');
const dictionary = source.slice(dictionaryStart, source.indexOf('\n};', dictionaryStart) + 3);
const messages = {...vm.runInNewContext(`${dictionary}\ndictionary`),...filterStrings,...relayStrings,...homeStrings};
const translate=language=>key=>messages[key]?.[language]??key;
function display(snapshot,language=0,options={}){
 return renderHome({snapshot,lang:language?'fr':'en',t:translate(language),esc:value=>String(value??''),toggle:()=>'',...options});
}
function healthy(){
 return {installed:true,status:{running:true,engine_generation:1,phase:'recursive_local_root',health:{state:'healthy',checked_at:Date.now()/1000}},
  preferences:{enabled:true,filtering:{enabled:true}},filtering:{rules:100},network:{route:{local_default:true}}};
}
function render(state, language = 0, enabled = true, reason = undefined, networkFailure = undefined, relayed = false) {
 const snapshot = {installed:true,status:{running:enabled,phase:enabled?'recursive_local_root':'paused',health:state?{state,checked_at:Date.now()/1000,upstream_attempt_reason:reason,network_failure:networkFailure}:undefined,...(relayed?{resolution_mode:'relay',fallback_label:'Relais personnalisé'}:{})},preferences:{enabled,share_lan:false}};
 return display(snapshot,language);
}
test('a slow first contact has no verified status or editable controls',()=>{
 const html=display({},1,{slowPoll:true});
 assert.match(html,/Connexion au service/);
 assert.match(html,/id="power"[^>]+disabled/);
 assert.doesNotMatch(html,/Service indisponible|État à confirmer|overview ready|DNS désactivé/);
});
test('local listener readiness never implies public DNS readiness',()=>{
 for(const state of [undefined,'checking']) for(const language of [0,1]){
  const html=render(state,language);
  assert.match(html,language===0?/Checking DNS resolution/:/Vérification de la résolution/);
  assert.doesNotMatch(html,/resolver is ready|résolveur personnel est prêt/);
  assert.match(html,/aria-checked="true"/);
 }
 for(const language of [0,1]) assert.match(render('healthy',language),language===0?/resolver is ready/:/résolveur personnel est prêt/);
});
test('external DNS refusal stays actionable while rechecking without promising a restart',()=>{
 for(const state of ['degraded','recovering']) for(const language of [0,1]) {
  const html=render(state,language,true,'CHECKING_AUTHORITY_TRANSPORTS','AUTHORITATIVE_DNS_REFUSED');
  assert.match(html,language===0?/Direct DNS access refused/:/Accès DNS refusé/);
  assert.match(html,language===0?/Direct DNS queries are refused on this network/:/requêtes DNS directes sont refusées sur ce réseau/);
  assert.doesNotMatch(html,/reconnecting automatically|Reconnexion automatique|resolver is ready|résolveur personnel est prêt/);
  assert.match(html,/aria-checked="true"/);
 }
 for(const state of ['healthy','partial','checking','offline']) {
  assert.doesNotMatch(render(state,0,true,undefined,'AUTHORITATIVE_DNS_REFUSED'),/Direct DNS access refused|Direct DNS queries are refused/);
 }
 assert.doesNotMatch(render('degraded',0,false,undefined,'AUTHORITATIVE_DNS_REFUSED'),/Direct DNS access refused|Direct DNS queries are refused/);
 assert.match(render('degraded',0,true,'CHECKING_AUTHORITY_TRANSPORTS','AUTHORITATIVE_DNS_UNREACHABLE'),/DNS authorities unreachable/);
});
test('failed, offline and intentionally paused DNS keep distinct truthful states',()=>{
 assert.match(render('degraded'),/DNS resolution disrupted/);
 assert.match(render('degraded'),/DNS lookups are failing. Checking automatically/);
 assert.doesNotMatch(render('degraded'),/Reconnecting automatically/);
 assert.match(render('degraded',0,true,'AUTHORITATIVE_DNS_UNREACHABLE'),/authorities are not responding on this network/);
 assert.doesNotMatch(render('healthy',0,true,'AUTHORITATIVE_DNS_UNREACHABLE'),/authorities are not responding/);
 assert.match(render('offline'),/Waiting for the network/);
 assert.match(render('degraded',0,false),/DNS disabled/);
 assert.doesNotMatch(render('degraded',0,false),/DNS resolution disrupted|Checking DNS resolution|resolver is ready/);
});
test('relay mode reports local validation and never diagnoses direct access failure',()=>{
 assert.match(render('healthy',0,true,undefined,undefined,true),/Custom relay/);
 assert.match(render('healthy',1,true,undefined,undefined,true),/vérification DNSSEC restent sur cet ordinateur/);
 const failing=render('degraded',0,true,undefined,'AUTHORITATIVE_DNS_REFUSED',true);
 assert.match(failing,/DNS resolution disrupted/);
 assert.doesNotMatch(failing,/Direct DNS access refused/);
});
test('only fresh evidence can mark the local resolver ready',()=>{
 for(const language of [0,1]){
  for(const state of ['inconclusive','policy_limited','unknown','partial'])assert.doesNotMatch(render(state,language),/overview ready/);
  assert.match(render('policy_limited',language),language?/Contrôle limité/:/Limited check/);
  const snapshot=healthy();
  for(const stamp of [undefined,null,0,Date.now()/1000-151,Date.now()/1000+60]){
   snapshot.status.health.checked_at=stamp;
   assert.match(display(snapshot,language),language?/État à confirmer/:/Status unconfirmed/);
  }
  const stale=display(healthy(),language,{pollError:'timeout'});
  assert.doesNotMatch(stale,/overview ready|100 rules|100 règles|<strong>KORBEN DNS/);
  assert.match(stale,/id="test"[^>]+disabled/);
 }
});
test('system route and filter health do not inherit local engine status',()=>{
 const snapshot=healthy();
 assert.match(display(snapshot,1),/<strong>100 règles/);
 snapshot.network.route={local_default:false,default_servers:['192.0.2.1']};
 snapshot.filtering.sources=[{error:'FILTER_CACHE'}];
 assert.match(display(snapshot,1),/<strong>Autre DNS/);
 assert.match(display(snapshot,1),/<strong>Listes à vérifier/);
 snapshot.network.route.tailscale_override=true;
 assert.match(display(snapshot),/<strong>Tailscale/);
 snapshot.network.route={local_default:false,tailscale_override:false,wireguard_override:true,wireguard_conflict:false,default_servers:['10.10.0.1']};
 assert.match(display(snapshot),/<strong>WireGuard/);
 assert.match(display(snapshot),/overview ready/);
 snapshot.network.route={local_default:false,tailscale_override:false,wireguard_override:true,wireguard_conflict:true,default_servers:['10.10.0.1','127.0.0.1']};
 for(const language of [0,1]){
  const html=display(snapshot,language);
  assert.match(html,language?/<strong>Conflit WireGuard/:/<strong>WireGuard conflict/);
  assert.match(html,/overview warning/);
  assert.match(html,language?/Conflit DNS avec WireGuard/:/DNS conflict with WireGuard/);
  assert.match(html,language?/priorité DNS exclusive/:/exclusive DNS priority/);
  assert.doesNotMatch(html,/overview ready/);
 }
 snapshot.preferences.manage_system_dns=false;
 assert.match(display(snapshot),/overview ready/);
 snapshot.preferences.manage_system_dns=true;
 snapshot.status={running:false,phase:'unavailable'};
 assert.match(display(snapshot),/Service unavailable/);
 assert.doesNotMatch(display(snapshot),/DNS disabled/);
});
test('a command requires explicit confirmation, not a missing or ambiguous status',()=>{
 const snapshot=healthy();
 assert.equal(powerConfirmed(snapshot,true),true);
 for(const phase of ['starting','recovering','unavailable','error','unknown']){
  snapshot.status.phase=phase;
  assert.equal(powerConfirmed(snapshot,true),false);
  assert.equal(powerConfirmed(snapshot,false),false);
 }
 snapshot.status={running:false,phase:'paused'};
 assert.equal(powerConfirmed(snapshot,false),false);
 snapshot.preferences.enabled=false;
 assert.equal(powerConfirmed(snapshot,false),true);
 snapshot.status.phase='unavailable';
 assert.equal(powerConfirmed(snapshot,false),false);
});
test('a test result is scoped to the current engine, route and policy, not counters',()=>{
 const snapshot=healthy(),context=testContext(snapshot);
 snapshot.status.queries=100;
 snapshot.status.health.state='partial';
 assert.equal(testContext(snapshot),context);
 for(const update of [value=>value.status.engine_generation++,value=>value.network.route.local_default=false,
  value=>value.preferences.relay={mode:'official'},value=>value.filtering.rules++,value=>value.status.controller_pid=123]){
  const next=structuredClone(snapshot);update(next);assert.notEqual(testContext(next),context);
 }
 snapshot.status.running=false;
 assert.equal(testContext(snapshot),null);
});
test('connection report keeps the two checks independent and needs an IPv4 answer',()=>{
 const success={rcode:0,result:'NOERROR',addresses:['192.0.2.1'],duration_ms:4.2};
 for(const language of [0,1]){
  const report=(local,system)=>connectionReport({local,system_uses_app:system},translate(language),language?'fr':'en');
  assert.equal(report(success,true).ok,true);
  for(const [rcode,result] of [[2,'SERVFAIL'],[3,'NXDOMAIN'],[5,'REFUSED']]){
   const answer=report({...success,rcode,result},true);
   assert.equal(answer.ok,false);assert.match(answer.text,new RegExp(result));assert.match(answer.text,/KORBEN DNS/);
  }
  for(const addresses of [[],['::1'],['0.0.0.0'],['garbage']])assert.equal(report({...success,addresses},true).ok,false);
  assert.equal(report(null,true).ok,false);
  assert.equal(report(success,false).ok,false);
  assert.match(report(success,null).text,language?/non concluant/:/inconclusive/);
  assert.equal(report(success,null).ok,false);
 }
});
