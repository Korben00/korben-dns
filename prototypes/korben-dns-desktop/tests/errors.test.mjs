import test from 'node:test';
import assert from 'node:assert/strict';
import {localizeError} from '../ui/errors.js';

test('Windows service repair errors distinguish a failed operation from an unanswered request',()=>{
 const install='The installation did not complete successfully';
 const attach='The DNS service did not attach to this application';
 assert.match(localizeError(install,'fr'),/relancez l’installeur/);
 assert.match(localizeError(install,'en'),/installer again/);
 assert.match(localizeError(attach,'fr'),/n’a pas répondu/);
 assert.equal(localizeError(attach,'en'),attach);
});

test('STATE_ENTRY_BLOCKED returns neutral localized messages without unsafe commands',()=>{
 const fr=localizeError('STATE_ENTRY_BLOCKED','fr');
 const en=localizeError('STATE_ENTRY_BLOCKED','en');
 assert.notEqual(fr,'STATE_ENTRY_BLOCKED');
 assert.notEqual(en,'STATE_ENTRY_BLOCKED');
 assert.match(fr,/dossier de données du service/i);
 assert.match(fr,/Redémarrez/i);
 assert.match(en,/service data folder/i);
 assert.match(en,/Restart/i);
 for(const text of [fr,en]){
  assert.doesNotMatch(text,/takeown|icacls|acl|sddl|reparse|symlink|junction|squat/i);
 }
});
