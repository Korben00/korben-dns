import assert from 'node:assert/strict';
import test from 'node:test';
import {relayDraft,relaySelection,sameRelay,replaceRelay,activeRelay,relayStrings} from '../ui/relay.js';

const custom=(url,bootstrap_ip='')=>relaySelection({mode:'custom',url,bootstrap_ip},false);

test('a hostname requires a numeric address; IPv4 and bracketed IPv6 do not',()=>{
 assert.equal(custom('https://relay.example').valid,false);
 assert.equal(custom('https://relay.example','other.example').valid,false);
 assert.deepEqual(custom(' https://relay.example:8443/ ','2001:db8::3').value,
   {mode:'custom',url:'https://relay.example:8443/',bootstrap_ip:'2001:db8::3'});
 assert.deepEqual(custom('https://192.0.2.3').value,{mode:'custom',url:'https://192.0.2.3'});
 assert.deepEqual(custom('https://[2001:db8::3]').value,{mode:'custom',url:'https://[2001:db8::3]'});
});

test('relay excludes local endpoints even with a separate bootstrap address',()=>{
 for(const ip of ['::1','127.0.0.2','::ffff:127.0.0.1','fe80::1','169.254.1.1']) {
   assert.equal(custom('https://relay.example',ip).valid,false,ip);
   assert.equal(custom(`https://${ip.includes(':')?`[${ip}]`:ip}`,'192.0.2.3').valid,false,ip);
 }
 assert.equal(custom('https://localhost','192.0.2.3').valid,false);
 assert.equal(custom('https://192.168.1.2').valid,true);
});

test('relay form rejects ambiguous or credential-bearing URLs',()=>{
 for(const url of [
   'http://relay.example','https://u:p@relay.example','https://@relay.example',
   'https://relay.example?','https://relay.example#',
   'https://relay.example:','https://relay.example:65536',
   'https://127.1','https://0x7f000001','https://relay.example/a/../b','https://relay.example/v1/query',
   'https://relay.example/%2e','https://relay.example\\evil.test',
 ]) assert.equal(custom(url,'192.0.2.3').valid,false,url);
});

test('official availability and removing a relay preserve other preferences',()=>{
 const fallback={label:'Personal fallback',addresses:['192.0.2.4']};
 const original={enabled:true,encrypted_fallback:fallback,encrypted_fallback_always:true};
 assert.equal(relaySelection({mode:'official'},false).valid,false);
 const selection=relaySelection({mode:'official'},true);
 assert.deepEqual(selection,{valid:true,value:{mode:'official'}});
 const applied=replaceRelay(original,selection.value);
 assert.deepEqual(applied.relay,{mode:'official'});
 assert.equal(applied.encrypted_fallback,fallback);
 assert.equal(applied.encrypted_fallback_always,true);
 assert.deepEqual(relayDraft(applied.relay),{mode:'official',url:'',bootstrap_ip:''});
 assert.deepEqual(replaceRelay(applied,null),original);
 assert.equal('relay' in original,false);
 assert.equal(sameRelay(null,undefined),true);
});

test('active relay status is localized and separate from a delegated provider',()=>{
 const t=key=>relayStrings[key][0];
 assert.equal(activeRelay({running:true,resolution_mode:'relay',fallback_label:'Relais officiel'},t),'Official relay');
 assert.equal(activeRelay({running:true,resolution_mode:'relay',fallback_label:'Relais personnalisé'},t),'Custom relay');
 assert.equal(activeRelay({running:true,resolution_mode:'encrypted',fallback_label:'Relais officiel'},t),null);
 assert.equal(activeRelay({running:false,resolution_mode:'relay',fallback_label:'Relais officiel'},t),null);
});
