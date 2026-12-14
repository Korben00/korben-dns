import test from 'node:test';
import assert from 'node:assert/strict';
import {normalizeFilterURL,validFilterDomain,normalizeFilterDomain,renderFilters,filterStrings,normalizeBlockRule} from '../ui/filtering.js';
import {localizeError} from '../ui/errors.js';
test('source error messages distinguish retained downloads from unavailable or over-budget policies',()=>{
 const context={t:k=>filterStrings[k]?.[0]??k,esc:s=>String(s??''),settings:{enabled:true,sources:[{name:'List',url:'https://example.org/list',enabled:true}],allow:[],block:[]},button:()=>'',toggle:()=>'',row:()=>'',section:(n,b)=>n+b,busy:false,installed:true,decision:null,testName:'',exception:'',running:true};
 for(const code of ['FILTER_CACHE','FILTER_TOTAL','FILTER_FETCH']){
  const view={sources:[{url:'https://example.org/list',errorCode:code,error:localizeError(code,'en')}]};
  assert.equal(renderFilters({...context,view}).includes(filterStrings.lastGood[0]),code==='FILTER_FETCH',code);
 }
});
test('HaGeZi CDN versions belong to the path, not to the server credentials',()=>{
 const address='https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/light.txt';
 assert.equal(normalizeFilterURL(address),address);
 assert.equal(normalizeFilterURL('https://CDN.JSDELIVR.NET:443/gh/hagezi/dns-blocklists@latest/adblock/light.txt'),address);
 for(const prefix of ['@','reader@','reader:password@']){
  assert.equal(normalizeFilterURL(address.replace('://',`://${prefix}`)),null);
 }
});
test('subscription and exception forms reject unsafe or duplicate-normalized inputs',()=>{
 assert.equal(normalizeFilterURL(' https://EXAMPLE.org:443/list.txt '),'https://example.org/list.txt');
 for(const u of ['http://example.org/f','https://user@example.org/f','https://127.0.0.1/f','https://example.org:8443/f','https://router.local/f','https://example.org/f#x'])assert.equal(normalizeFilterURL(u),null,u);
 assert.equal(normalizeFilterDomain(' Ads.Example.ORG. '),'ads.example.org');
 assert.ok(validFilterDomain('ads.example.org'));
 for(const d of ['https://example.org','*.example.org','1.2.3.4','x\nserver:.example'])assert.equal(validFilterDomain(d),false,d);
 assert.match(localizeError('FILTER_EMPTY','fr'),/Aucune règle/);
 assert.match(localizeError('FILTER_EMPTY','en'),/No compatible/);
});
test('list names and decisions are escaped before rendering, no false unblock for allowed domains',()=>{
 const esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
 const t=k=>filterStrings[k]?.[0]??k;
 const context={t,esc,settings:{enabled:true,sources:[{name:'<img onerror="bad">',url:'https://example.org/list',enabled:true}],allow:['ok.example.org']},view:{sources:[]},button:()=>'',toggle:()=>'',row:()=>'',section:(n,b)=>n+b,busy:false,installed:true,decision:{blocked:true,domain:'bad.example.org',source:'<svg/onload=bad>'},testName:'bad.example.org',exception:'ok.example.org',running:true};
 const html=renderFilters(context);
 assert.ok(!html.includes('<img'));assert.ok(!html.includes('<svg/'));
 assert.match(html,/data-filter-allow="bad.example.org"/);
 assert.match(html,/id="filter-allow" disabled/);
});

test('personal block rules keep exact and descendant semantics, reject unsupported syntax and canonicalize duplicates',()=>{
 for(const [input,output] of [[' Ads.Example.ORG. ','ads.example.org'],['|ADS.example.org|','ads.example.org'],['*.Example.ORG.','*.example.org'],['||Example.ORG.^','||example.org^']])assert.equal(normalizeBlockRule(input),output);
 for(const input of ['*','*.com','ad*.example.org','example.*','||*.example.org^','/ads.*/','@@||example.org^','||example.org^$important','https://example.org/ads','example.org\nserver:','x.rpz-ip','127.0.0.1'])assert.equal(normalizeBlockRule(input),null,input);
 const t=k=>filterStrings[k]?.[0]??k,esc=s=>String(s??'').replaceAll('<','&lt;').replaceAll('>','&gt;');
 const context={t,esc,settings:{enabled:true,sources:[],block:['ads.example.org'],allow:[]},view:{sources:[]},button:()=>'',toggle:()=>'',row:()=>'',section:(n,b)=>n+b,busy:false,installed:true,decision:{blocked:true,domain:'ads.example.org',reason:'user_block',source:'KORBEN DNS'},testName:'ads.example.org',exception:'',blockRule:'|ADS.example.org|',running:true};
 const html=renderFilters(context);assert.match(html,/This rule is already added/);assert.match(html,/id="filter-block-add" type="submit" disabled/);assert.match(html,/Blocked by My blocks/);assert.match(html,/data-filter-unblock-rule="0"/);
 assert.ok(!renderFilters({...context,blockRule:'<svg/onload=bad>'}).includes('<svg/'));
});
