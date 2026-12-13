import test from 'node:test';
import assert from 'node:assert/strict';
import {normalizeSuffix,normalizeHost,canonicalIP,duplicateRecord,validHost,validSuffix} from '../ui/domain.js';
test('canonicalization prevents duplicate IPv4 and IPv6 records before submission',()=>{
 const zone={suffix:'private',records:[{host:'NAS',ip:'2001:db8:0:0:0:0:0:1'},{host:'photos',ip:'192.168.1.8'}]};
 assert.equal(normalizeSuffix(' .PrIvAtE. '),'private');assert.equal(normalizeHost(' NAS. '),'nas');
 assert.equal(canonicalIP('2001:db8::1'),'2001:db8::1');assert.ok(duplicateRecord(zone,'nas',canonicalIP('2001:0db8::1')));
 assert.ok(duplicateRecord(zone,' PHOTOS. ',canonicalIP('192.168.1.8')));
 assert.equal(duplicateRecord(zone,'nas',canonicalIP('2001:db8::2')),false);
 assert.equal(duplicateRecord(zone,'other',canonicalIP('192.168.1.8')),false);
});
test('reject invalid addresses and public/reserved extensions',()=>{
 for(const ip of ['','127.1','001.2.3.4','192.168.1.999','1.2.3.4/24','1.2.3.4:53','::','ff02::1','0.0.0.0','http://1.2.3.4','a::b::c','[::1]'])assert.equal(canonicalIP(ip),null,ip);
 for(const s of ['com','local','localhost','onion','bad name','a\nserver:', '-test','abc-','*.private'])assert.equal(validSuffix(s),false,s);
 assert.ok(validHost('@'));assert.ok(validHost('some.nas'));assert.equal(validHost(''),false);assert.ok(validSuffix('my-private'));
});
