import test from 'node:test';
import assert from 'node:assert/strict';
import {setImmediate as settle} from 'node:timers/promises';

function deferred(){
 let resolve,reject;
 const promise=new Promise((accept,fail)=>{resolve=accept;reject=fail;});
 return {promise,resolve,reject};
}

async function desktop(context){
 const events={},requests=[],timeouts=new Map();
 let tick,html='',writes=0;
 const app={setAttribute(){},querySelector(){},querySelectorAll(){return [];},set innerHTML(value){html=value;writes++;}};
 const buttons={'#exit-keep':{},'#exit-restore':{},'#exit-cancel':{}};
 const dialog={open:false,showModal(){this.open=true;},close(){this.open=false;this.onclose?.();},
  querySelectorAll:()=>Object.values(buttons),setAttribute(){},removeAttribute(){}};
 const elements={'#dialog':dialog,'#exit-status':{},...buttons};
 const service={installed:true,owner_matches:true,language:'fr',platform:'windows',
  status:{running:true,phase:'recursive_local_root',controller_pid:100,engine_generation:1,health:{state:'healthy',checked_at:Date.now()/1000}},
  preferences:{enabled:true,share_lan:true,filtering:{enabled:true},zones:[]},
  network:{route:{local_default:true}},lan:[{address:'192.168.1.30'}],filtering:{rules:23}};
 const handlers={snapshot:()=>structuredClone(service)};
 const invoke=async (name,args)=>{requests.push(name);return handlers[name]?.(args);};
 const document={documentElement:{},querySelector:selector=>elements[selector]??app,addEventListener:(name,handler)=>{events[name]=handler;}};
 globalThis.document=document;
 globalThis.window={__TAURI__:{core:{invoke},event:{listen:(name,handler)=>{events[name]=handler;}}}};
 context.after(()=>{delete globalThis.window;delete globalThis.document;});
 context.mock.method(globalThis,'setInterval',callback=>{tick=callback;});
 context.mock.method(globalThis,'setTimeout',(callback,delay)=>{timeouts.set(delay,callback);return {callback,delay};});
 context.mock.method(globalThis,'clearTimeout',timer=>{if(timer&&timeouts.get(timer.delay)===timer.callback)timeouts.delete(timer.delay);});
 await import(`../ui/app.js?test=${encodeURIComponent(context.name)}`);
 await settle();
 const click=(id,dataset={})=>events.click({target:{closest:()=>({id,dataset})}});
 return {service,handlers,requests,click,tick,timeouts,dialog,elements,events,get html(){return html;},get writes(){return writes;}};
}

test('adding a versioned filter preserves the URL, explains invalid links and prevents duplicates',async context=>{
 const ui=await desktop(context);
 const address='https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/pro.txt';
 const link={value:''},submit={},hint={},form={};
 Object.assign(ui.elements,{'#list-name':{value:'HaGeZi Pro'},'#list-url':link,'#modal-cancel':{},'#modal-submit':submit,'#form-hint':hint,'#modal-form':form});
 Object.assign(ui.dialog,{querySelector(){},addEventListener(name,handler){this[name]=handler;},removeEventListener(name){delete this[name];}});
 ui.handlers.configure=({preferences})=>({...ui.service,preferences});
 await ui.click('filter-add');
 link.value='https://user@cdn.jsdelivr.net/list.txt';ui.dialog.input();
 assert.ok(submit.disabled);assert.match(hint.textContent,/URL HTTPS/);
 link.value=address;ui.dialog.input();
 assert.equal(submit.disabled,false);assert.equal(hint.textContent,'');
 await form.onsubmit({preventDefault(){}});
 assert.ok(!ui.dialog.open);assert.ok(ui.requests.includes('configure'));
 await ui.click('filter-add');
 assert.ok(submit.disabled);assert.match(hint.textContent,/déjà/);
});

test('tray and home quit restore DNS automatically without a choice dialog',async context=>{
 const ui=await desktop(context);
 await ui.click('quit');assert.equal(ui.dialog.open,false);
 assert.equal(ui.requests.filter(name=>name==='quit').length,1);
 assert.ok(!ui.requests.includes('restore_network'));
 ui.events['quit-requested']();await settle();
 assert.equal(ui.dialog.open,false);
 assert.equal(ui.requests.filter(name=>name==='quit').length,2);
});

test('manual recovery modal requires confirmation and keeps the dialog open on failure',async context=>{
 const ui=await desktop(context),operation=deferred();
 ui.service.preferences.enabled=false;
 ui.service.status={phase:'paused',running:false};
 ui.service.network={route:{local_default:true,default_servers:['127.0.0.1','::1']}};
 ui.tick();await settle();assert.match(ui.html,/id="restore"/);
 ui.handlers.restore_network=({quitAfter})=>{assert.equal(quitAfter,false);return operation.promise;};
 await ui.click('restore');assert.ok(ui.dialog.open);assert.doesNotMatch(ui.dialog.innerHTML,/exit-keep/);
 const submit=ui.elements['#exit-restore'].onclick;
 const pending=submit();await submit();
 assert.equal(ui.requests.filter(name=>name==='restore_network').length,1);
 operation.resolve({restored:false});await pending;await settle();
 assert.match(ui.elements['#exit-status'].textContent,/ne sont pas confirmés/);
 assert.equal(ui.elements['#exit-restore'].disabled,false);
 assert.ok(ui.dialog.open&&!ui.requests.includes('quit'));
 ui.handlers.restore_network=()=>{throw 'RESTORE_FAILED';};
 await submit();await settle();assert.ok(ui.dialog.open);
 assert.match(ui.elements['#exit-status'].textContent,/annulée ou interrompue/);
 ui.elements['#toast']={classList:{add(){},remove(){}}};
 ui.handlers.restore_network=()=>({restored:true});await submit();
 assert.ok(!ui.dialog.open&&!ui.requests.includes('quit'));
});

test('current DNS follows real adapter addresses across startup, active and disabled states',async context=>{
 const ui=await desktop(context);
 ui.service.preferences.enabled=false;
 ui.service.status={phase:'starting',running:false};
 ui.service.network={route:{local_default:false,default_servers:['192.168.1.1']}};
 ui.tick();await settle();
 assert.match(ui.html,/DNS actuel<\/span><code>192\.168\.1\.1<\/code>/);
 assert.doesNotMatch(ui.html,/127\.0\.0\.1/);
 assert.doesNotMatch(ui.html,/id="restore"/);
 ui.service.preferences.enabled=true;
 ui.service.status={phase:'recursive_local_root',running:true,health:{state:'healthy',checked_at:Date.now()/1000}};
 ui.service.network={route:{local_default:true,default_servers:['127.0.0.1','::1']}};
 ui.tick();await settle();
 assert.match(ui.html,/DNS actuel<\/span><code>127\.0\.0\.1 · ::1<\/code>/);
 ui.service.preferences.enabled=false;
 ui.service.status={phase:'paused',running:false};
 ui.service.network={route:{local_default:false,default_servers:['192.168.1.1']}};
 ui.tick();await settle();
 assert.match(ui.html,/DNS actuel<\/span><code>192\.168\.1\.1<\/code>/);
 assert.doesNotMatch(ui.html,/127\.0\.0\.1/);
 assert.doesNotMatch(ui.html,/id="restore"/);
});

test('pause offers recovery without quitting and another owner cannot restore',async context=>{
 const ui=await desktop(context);
 ui.service.preferences.enabled=false;
 ui.service.status={phase:'paused',running:false};
 ui.tick();await settle();assert.match(ui.html,/id="restore"/);
 await ui.click('restore');assert.ok(ui.dialog.open);assert.doesNotMatch(ui.dialog.innerHTML,/exit-keep/);
 ui.handlers.restore_network=({quitAfter})=>{assert.equal(quitAfter,false);throw 'RESTORE_UNCONFIRMED';};
 await ui.elements['#exit-restore'].onclick();await settle();
 assert.ok(ui.dialog.open&&!ui.requests.includes('quit'));
 ui.elements['#exit-cancel'].onclick();ui.service.owner_matches=false;
 ui.tick();await settle();assert.doesNotMatch(ui.html,/id="restore"/);
 await ui.click('restore');assert.ok(!ui.dialog.open);
});

test('one poll at a time; delayed failures never roll back a confirmed stop',async context=>{
 const ui=await desktop(context);
 assert.match(ui.html,/overview ready/);
 ui.tick();await settle();assert.equal(ui.writes,1);
 const late=deferred(),command=deferred();
 ui.handlers.snapshot=()=>late.promise;
 ui.tick();ui.tick();ui.tick();
 assert.equal(ui.requests.filter(name=>name==='snapshot').length,3);
 ui.handlers.power=()=>command.promise;
 const stopping=ui.click('power');await ui.click('power');
 assert.equal(ui.requests.filter(name=>name==='power').length,1);
 assert.match(ui.html,/Désactivation du DNS/);
 ui.service.preferences.enabled=false;
 ui.service.status={running:false,phase:'paused'};
 ui.handlers.snapshot=()=>structuredClone(ui.service);
 command.resolve(structuredClone(ui.service));await stopping;
 late.reject('stale failure');await settle();
 assert.match(ui.html,/overview quiet/);
 assert.doesNotMatch(ui.html,/stale failure|192\.168\.1\.30|overview ready/);
});

test('a start acknowledgement waits for running state and a fresh health check',async context=>{
 const ui=await desktop(context);
 ui.service.preferences.enabled=false;
 ui.service.status={phase:'paused',running:false};
 ui.tick();await settle();
 const confirmation=deferred();
 ui.handlers.snapshot=()=>confirmation.promise;
 ui.handlers.power=({enabled})=>({installed:true,status:{phase:'starting',running:false},preferences:{enabled}});
 await ui.click('power');
 assert.match(ui.html,/class="power pending"/);
 ui.timeouts.get(10000)();
 assert.match(ui.html,/Activation du DNS/);
 assert.doesNotMatch(ui.html,/Service indisponible|État à confirmer|overview ready/);
 ui.service.preferences.enabled=true;
 ui.service.status={phase:'recursive_remote_root',running:true,health:{state:'checking'}};
 confirmation.resolve(structuredClone(ui.service));await settle();
 assert.match(ui.html,/Vérification de la résolution/);
 assert.doesNotMatch(ui.html,/overview ready|class="power pending"/);
 ui.service.status.health={state:'healthy',checked_at:Date.now()/1000};
 ui.handlers.snapshot=()=>structuredClone(ui.service);
 ui.tick();await settle();assert.match(ui.html,/overview ready/);
});

test('a reopening controller can take longer than one refresh without announcing an outage',async context=>{
 const ui=await desktop(context);
 ui.service.status={phase:'starting',running:false};
 ui.tick();await settle();
 const response=deferred();ui.handlers.snapshot=()=>response.promise;
 ui.tick();ui.timeouts.get(10000)();
 assert.match(ui.html,/Activation du DNS/);
 assert.doesNotMatch(ui.html,/Service indisponible|État à confirmer|192\.168\.1\.30|overview ready/);
 await ui.click('share');assert.ok(!ui.requests.includes('configure'));
 response.resolve({installed:true,status:{phase:'unavailable',running:false}});await settle();
 assert.match(ui.html,/Service indisponible/);
 assert.doesNotMatch(ui.html,/Activation du DNS/);
});

test('help distinguishes removing the service from pausing it',async context=>{
 const ui=await desktop(context);
 await ui.click('',{page:'help'});
 assert.match(ui.html,/Rétablit les anciens DNS du réseau et supprime le service et ses réglages/);
 assert.doesNotMatch(ui.html,/Localhost reste configuré/);
});

test('a real engine failure ends activation immediately and is not an IPC outage',async context=>{
 const ui=await desktop(context);
 ui.service.preferences.enabled=false;
 ui.service.status={phase:'paused',running:false};
 ui.tick();await settle();
 ui.handlers.power=({enabled})=>({installed:true,status:{phase:'starting',running:false},preferences:{enabled}});
 ui.handlers.snapshot=()=>({installed:true,status:{phase:'error',running:false,message:'Failed <startup>'},preferences:{enabled:true}});
 await ui.click('power');await settle();
 assert.match(ui.html,/Échec du démarrage du DNS/);
 assert.doesNotMatch(ui.html,/Service indisponible|class="power pending"|overview ready/);
 await ui.click('',{page:'help'});
 assert.match(ui.html,/Failed &lt;startup&gt;/);
 assert.doesNotMatch(ui.html,/<startup>/);
});

test('a local TCP denial is distinct from a later control timeout and names conflicting software',async context=>{
 const ui=await desktop(context);
 ui.service.network.route.local_default=false;
 ui.service.status={phase:'error',running:false,conflict_program:'AdGuardSvc',conflict_dns:'127.0.0.2'};
 ui.service.startup_diagnostics={last_engine_failure:{code:'local_dns_blocked',trace:{local_canary_tcp:'access_denied',tcp_io:'connect',tcp_listener:'engine',third_party_loopback_dns:true}}};
 ui.tick();await settle();
 assert.match(ui.html,/Un autre programme gère déjà vos DNS/);
 assert.match(ui.html,/AdGuardSvc.*127\.0\.0\.2/);
 ui.service.status={phase:'error',running:false};
 ui.service.startup_diagnostics={last_engine_failure:{code:'port_53_blocked'}};
 ui.tick();await settle();
 assert.match(ui.html,/Port DNS 53 inaccessible/);
 assert.match(ui.html,/fournisseur d’accès Internet.*port DNS 53/);
 ui.service.status.phase='unavailable';
 ui.service.startup_diagnostics.service_error='control_timeout';
 ui.tick();await settle();
 assert.match(ui.html,/Délai de réponse du service dépassé/);
 assert.doesNotMatch(ui.html,/Un autre programme gère déjà vos DNS/);
});

test('a local port conflict names the owning program and stays distinct from outbound denials',async context=>{
 const ui=await desktop(context);
 ui.service.network.route.local_default=false;
 ui.service.status={phase:'error',running:false,conflict_program:'dnsmasq'};
 ui.service.startup_diagnostics={last_engine_failure:{code:'local_port_53_in_use'}};
 ui.tick();await settle();
 assert.match(ui.html,/Port DNS 53 déjà utilisé/);
 assert.match(ui.html,/dnsmasq/);
 await ui.click('',{page:'help'});
 ui.elements['#toast']={classList:{add(){},remove(){}}};
 ui.handlers.export_diagnostics=()=>({authority_access_denied_10013:4});
 await ui.click('export');await settle();
 assert.match(ui.html,/port DNS local 53 était déjà occupé/);
 assert.match(ui.html,/Windows a refusé.*10013/);
 ui.handlers.export_diagnostics=()=>({authority_access_denied_10013:0});
 await ui.click('export');await settle();
 assert.doesNotMatch(ui.html,/10013/);
});

test('slow or missing snapshots hide obsolete LAN state and block edits until recovery',async context=>{
 const ui=await desktop(context);
 const read=deferred();ui.handlers.snapshot=()=>read.promise;
 ui.tick();ui.timeouts.get(10000)();
 assert.match(ui.html,/État à confirmer/);
 assert.match(ui.html,/En attente de la réponse du service local/);
 assert.doesNotMatch(ui.html,/192\.168\.1\.30|overview ready|Service indisponible|aria-checked="true"[^>]*aria-busy/);
 await ui.click('share');assert.ok(!ui.requests.includes('configure'));
 read.resolve({installed:true,status:{phase:'unavailable',running:false}});await settle();
 assert.doesNotMatch(ui.html,/192\.168\.1\.30|23 règles/);
 await ui.click('share');assert.ok(!ui.requests.includes('configure'));
 await ui.click('',{page:'filters'});assert.match(ui.html,/<fieldset[^>]*disabled/);
 await ui.click('share');assert.ok(!ui.requests.includes('configure'));
 ui.handlers.snapshot=()=>structuredClone(ui.service);
 ui.tick();await settle();assert.doesNotMatch(ui.html,/<fieldset[^>]*disabled|Réglages non vérifiés/);
 await ui.click('',{page:'home'});assert.match(ui.html,/192\.168\.1\.30/);
});

test('a late check cannot certify a new route, time out its successor or block pause',async context=>{
 const ui=await desktop(context);
 const reply={local:{rcode:0,result:'NOERROR',addresses:['192.0.2.1']},system_uses_app:true};
 const old=deferred(),current=deferred();ui.handlers.connection_test=()=>old.promise;
 const first=ui.click('test');const expired=ui.timeouts.get(12000);
 await ui.click('test');assert.equal(ui.requests.filter(name=>name==='connection_test').length,1);
 ui.service.status.engine_generation++;
 ui.tick();await settle();assert.match(ui.html,/chemin DNS a changé/);
 ui.handlers.connection_test=()=>current.promise;
 const second=ui.click('test');expired();old.resolve(reply);await first;
 assert.match(ui.html,/Test de korben.info/);
 ui.handlers.power=()=>({installed:true,status:{phase:'paused',running:false},preferences:{enabled:false}});
 await ui.click('power');current.resolve(reply);await second;
 assert.match(ui.html,/overview quiet/);assert.doesNotMatch(ui.html,/Adresse reçue/);
});

test('an unanswered connection check expires and a late success is discarded',async context=>{
 const ui=await desktop(context),late=deferred();
 ui.handlers.connection_test=()=>late.promise;
 const check=ui.click('test');ui.timeouts.get(12000)();
 assert.match(ui.html,/délai prévu/);assert.doesNotMatch(ui.html,/id="test"[^>]+disabled/);
 late.resolve({local:{rcode:0,result:'NOERROR',addresses:['192.0.2.1']},system_uses_app:true});await check;
 assert.match(ui.html,/délai prévu/);assert.doesNotMatch(ui.html,/Adresse reçue/);
});

test('a Windows WFP VPN blocker is named directly in the home refusal message',async context=>{
 const ui=await desktop(context);
 ui.service.network.route.local_default=false;
 ui.service.status={phase:'error',running:false,conflict_program:'NordVPN DNS Leak Protection',conflict_dns:'127.0.0.2'};
 ui.service.startup_diagnostics={last_engine_failure:{code:'local_dns_blocked'}};
 ui.tick();await settle();
 assert.match(ui.html,/Un autre programme gère déjà vos DNS/);
 assert.match(ui.html,/NordVPN DNS Leak Protection \(sur 127\.0\.0\.2\)/);
 ui.service.status={phase:'error',running:false,conflict_program:'NordVPN DNS Leak Protection'};
 ui.tick();await settle();
 assert.match(ui.html,/NordVPN DNS Leak Protection bloque l’accès au port DNS 53/);
});

 test('HTTPS relay settings and hints stay hidden until an official relay is available',async context=>{
 const ui=await desktop(context);
 ui.service.relay_official_available=false;
 await ui.click('',{page:'general'});
 assert.doesNotMatch(ui.html,/Transport DNS|Relais officiel|relay-form/);
 await ui.click('',{page:'home'});
 ui.service.network.route.local_default=false;
 ui.service.status={phase:'error',running:false};
 ui.service.startup_diagnostics={last_engine_failure:{code:'port_53_blocked'}};
 ui.tick();await settle();
 assert.match(ui.html,/Port DNS 53 inaccessible/);
 assert.doesNotMatch(ui.html,/relais HTTPS/i);
 ui.service.relay_official_available=true;
 ui.tick();await settle();
 await ui.click('',{page:'general'});
 assert.match(ui.html,/Transport DNS/);
});

test('English interface renders Current DNS, auto-restore notice, WFP blocker and port 53 refusal cleanly',async context=>{
 const ui=await desktop(context);
 ui.service.language='en';
 ui.service.relay_official_available=false;
 ui.service.preferences.enabled=false;
 ui.service.network={route:{local_default:false,default_servers:['192.168.1.1']}};
 ui.service.status={phase:'paused',running:false};
 ui.tick();await settle();
 assert.match(ui.html,/Current DNS<\/span><code>192\.168\.1\.1<\/code>/);
 assert.match(ui.html,/Disabling or quitting automatically restores network DNS/);
 ui.service.status={phase:'error',running:false,conflict_program:'NordVPN DNS Leak Protection',conflict_dns:'127.0.0.2'};
 ui.service.startup_diagnostics={last_engine_failure:{code:'local_dns_blocked'}};
 ui.tick();await settle();
 assert.match(ui.html,/Another program already manages DNS/);
 assert.match(ui.html,/NordVPN DNS Leak Protection \(on 127\.0\.0\.2\) already manages DNS and blocks port 53/);
 ui.service.status={phase:'error',running:false};
 ui.service.startup_diagnostics={last_engine_failure:{code:'port_53_blocked'}};
 ui.tick();await settle();
 assert.match(ui.html,/DNS port 53 unreachable/);
 assert.match(ui.html,/Your ISP, network, or another program is blocking DNS port 53/);
 assert.doesNotMatch(ui.html,/HTTPS relay/i);
 await ui.click('',{page:'general'});
 assert.doesNotMatch(ui.html,/DNS transport|Official relay|relay-form/);
});

test('the window stays hidden at login by default and the setting toggles through its own command',async context=>{
 const ui=await desktop(context);
 const calls=[];
 ui.service.window_at_login=false;
 ui.handlers.set_window_at_login=args=>{calls.push(args);ui.service.window_at_login=args.enabled;return args.enabled;};
 ui.tick();await settle();
 await ui.click('',{page:'general'});
 assert.match(ui.html,/Afficher la fenêtre à la connexion/);
 assert.match(ui.html,/id="login-window"[^>]*aria-checked="false"|aria-checked="false"[^>]*id="login-window"/);
 await ui.click('login-window');await settle();
 assert.deepEqual(calls,[{enabled:true}]);
 await ui.click('login-window');await settle();
 assert.deepEqual(calls,[{enabled:true},{enabled:false}]);
});

test('home credit and support tab render in French and English and invoke open_support_url',async context=>{
 const ui=await desktop(context);
 ui.elements['#toast']={classList:{add(){},remove(){}}};
 const opened=[];let copied='';
 ui.handlers.open_support_url=args=>{opened.push(args?.target);return true;};
 ui.handlers.copy=({value})=>{copied=value;return true;};
 assert.match(ui.html,/Fait avec ❤️ par/);
 assert.match(ui.html,/id="home-site"[^>]*>Korben/);
 assert.match(ui.html,/Soutenez-moi/);
 await ui.click('home-site',{openSupport:'site'});
 await ui.click('home-support',{openSupport:'patreon'});
 assert.deepEqual(opened,['site','patreon']);
 await ui.click('',{page:'support'});
 assert.match(ui.html,/Soutenir sur Patreon/);
 assert.match(ui.html,/Visiter korben\.info/);
 assert.match(ui.html,/https:\/\/www\.patreon\.com\/Korben/);
 assert.match(ui.html,/https:\/\/korben\.info/);
 assert.doesNotMatch(ui.html,/notice warning/);
 await ui.click('support-open',{openSupport:'patreon'});
 await ui.click('support-site',{openSupport:'site'});
 assert.deepEqual(opened,['site','patreon','patreon','site']);
 await ui.click('support-copy',{copy:'https://www.patreon.com/Korben'});
 assert.equal(copied,'https://www.patreon.com/Korben');
 ui.service.language='en';
 ui.tick();await settle();
 assert.match(ui.html,/Support on Patreon/);
 assert.match(ui.html,/Visit korben\.info/);
 await ui.click('',{page:'home'});
 assert.match(ui.html,/Made with ❤️ by/);
 assert.match(ui.html,/Support me/);
});
