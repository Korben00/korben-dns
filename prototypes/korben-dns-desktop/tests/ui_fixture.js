// Browser-only fixture for reviewing the real Windows/Linux frontend. Not
// bundled with the application and never used as evidence of DNS behaviour.
const fixture = {
 installed:true, owner_matches:true, language:'fr', platform:'windows', app_version:'fixture', version:'fixture', autostart:true, startup_dns:true, window_at_login:false,
 status:{running:true,phase:'recursive_local_root',root_in_use:true,engine_generation:1,health:{state:'healthy',checked_at:Math.floor(Date.now()/1000)}},
 network:{route:{local_default:true,tailscale_override:false,default_servers:['127.0.0.1','::1']}},relay_official_available:false,
 preferences:{enabled:true,share_lan:false,manage_system_dns:true,activity_until:0,zones:[],filtering:{enabled:true,sources:[{name:'AdGuard DNS',url:'https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt',enabled:true}],allow:[],block:[]}},
 filtering:{updating:false,rules:10000,sources:[{url:'https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt',rules:10000,ignored:3,updated_at:1793095200,error:null}]},
 activity:[{domain:'ads.example.org',kind:'A',result:'NXDOMAIN',source:'cache_or_local',duration_ms:0.1,at:1793095200,blocked_by:'AdGuard DNS'}],lan:[]
};
window.__TAURI__={event:{listen:async()=>()=>{}},core:{invoke:async(name,args={})=>{
 if(name==='configure'){fixture.preferences=structuredClone(args.preferences);return structuredClone(fixture);}
 if(name==='snapshot')return structuredClone(fixture);
 if(name==='autostart'){fixture.autostart=args.enabled;return args.enabled;}
 if(name==='set_startup_dns'){fixture.startup_dns=args.enabled;return args.enabled;}
 if(name==='set_window_at_login'){fixture.window_at_login=args.enabled;return args.enabled;}
 if(name==='check_filter'){const n=args.domain.trim().toLowerCase().replace(/\.+$/,'');const p=fixture.preferences.filtering;const allowed=p.allow.some(s=>n===s||n.endsWith('.'+s));const personal=(p.block??[]).some(r=>r.startsWith('||')?(n===r.slice(2,-1)||n.endsWith('.'+r.slice(2,-1))):r.startsWith('*.')?n.endsWith(r.slice(1)):n===r);return {domain:n,blocked:p.enabled&&!allowed&&(personal||p.sources.some(s=>s.enabled)&&n.endsWith('example.org')),source:personal?'KORBEN DNS':'AdGuard DNS',reason:allowed?'user_exception':personal?'user_block':'blocked'};}
 if(name==='connection_test')return {local:{rcode:0,result:'NOERROR',addresses:['192.0.2.1'],duration_ms:3.3},system_uses_app:true};
 if(name==='restore_network'){
  fixture.preferences.enabled=false;
  fixture.status={phase:'paused',running:false,engine_generation:fixture.status.engine_generation};
  fixture.network.route={local_default:false,default_servers:['192.0.2.1']};
  return {restored:true};
 }
 if(name==='power'){
  fixture.preferences.enabled=args.enabled;
  fixture.status.running=args.enabled;
  fixture.status.phase=args.enabled?'recursive_local_root':'paused';
  fixture.status.root_in_use=args.enabled;
  if(args.enabled){
   fixture.status.engine_generation++;
   fixture.status.health={state:'healthy',checked_at:Math.floor(Date.now()/1000)};
  }
  return structuredClone(fixture);
 }
 if(name==='refresh_filters')return structuredClone(fixture);
 if(name==='open_support_url')return true;
 return true;
}}};
