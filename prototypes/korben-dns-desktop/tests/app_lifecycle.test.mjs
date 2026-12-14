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
 context.mock.method(globalThis,'clearTimeout',timer=>{if(timeouts.get(timer.delay)===timer.callback)timeouts.delete(timer.delay);});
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

test('tray and home quit require a choice; cancellation and keeping DNS never invoke restore',async context=>{
 const ui=await desktop(context);
 await ui.click('quit');assert.ok(ui.dialog.open);
 assert.match(ui.dialog.innerHTML,/Quitter sans modifier les DNS/);
 assert.match(ui.dialog.innerHTML,/Rétablir les DNS du réseau et quitter/);
 ui.elements['#exit-cancel'].onclick();assert.equal(ui.dialog.open,false);
 assert.ok(!ui.requests.includes('quit')&&!ui.requests.includes('restore_network'));
 ui.events['quit-requested']();assert.ok(ui.dialog.open);
 await ui.elements['#exit-keep'].onclick();assert.equal(ui.dialog.open,false);
 assert.equal(ui.requests.filter(name=>name==='quit').length,1);
 assert.ok(!ui.requests.includes('restore_network'));
});

test('only explicit restoration can quit, and a missing confirmation keeps the dialog open',async context=>{
 const ui=await desktop(context),operation=deferred();
 ui.handlers.restore_network=({quitAfter})=>{assert.equal(quitAfter,true);return operation.promise;};
 await ui.click('quit');
 const submit=ui.elements['#exit-restore'].onclick;
 const pending=submit();await submit();
 assert.equal(ui.requests.filter(name=>name==='restore_network').length,1);
 assert.equal(ui.elements['#exit-keep'].disabled,true);
 operation.resolve({restored:false});await pending;await settle();
 assert.match(ui.elements['#exit-status'].textContent,/ne sont pas confirmés/);
 assert.equal(ui.elements['#exit-restore'].disabled,false);
 assert.ok(ui.dialog.open&&!ui.requests.includes('quit'));
 ui.handlers.restore_network=()=>{throw 'RESTORE_FAILED';};
 await submit();await settle();assert.ok(ui.dialog.open);
 assert.match(ui.elements['#exit-status'].textContent,/annulée ou interrompue/);
 ui.handlers.restore_network=()=>({restored:true});await submit();
 assert.ok(!ui.dialog.open&&!ui.requests.includes('quit'));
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
