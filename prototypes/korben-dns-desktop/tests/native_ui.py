#!/usr/bin/env python3
"""WebDriver tests against the installed Linux Tauri app, not a browser mock."""
import argparse
import base64
import json
from pathlib import Path
import subprocess
import time
import urllib.request
import urllib.error

parser=argparse.ArgumentParser();parser.add_argument('--port',type=int,default=9517);parser.add_argument('--session',required=True);parser.add_argument('--language',choices=['fr','en'],default='en');a=parser.parse_args()
base=f'http://127.0.0.1:{a.port}/session/{a.session}';passed=[];folder=Path('/tmp/korben-native-ui')/a.language;folder.mkdir(parents=True,exist_ok=True)
def request(path,data=None,method=None):
 req=urllib.request.Request(base+path,data=json.dumps(data).encode() if data is not None else None,headers={'Content-Type':'application/json'},method=method)
 try:
  with urllib.request.urlopen(req,timeout=40) as r:value=json.load(r)['value']
 except urllib.error.HTTPError as e:raise AssertionError(e.read().decode()) from e
 if isinstance(value,dict) and 'error' in value:raise AssertionError(value)
 return value
def js(script):return request('/execute/sync',{'script':script,'args':[]})
def poll(script,timeout=25):
 end=time.monotonic()+timeout
 while time.monotonic()<end:
  result=js(script)
  if result:return result
  time.sleep(.15)
 raise AssertionError('UI condition timed out: '+script)
def click(selector):return js(f'document.querySelector({json.dumps(selector)}).click();return true;')
def fill(selector,value):return js(f'let e=document.querySelector({json.dumps(selector)});e.value={json.dumps(value)};e.dispatchEvent(new Event("input",{{bubbles:true}}));return true;')
def native(command,args=None):return request('/execute/async',{'script':f'let done=arguments[arguments.length-1];window.__TAURI__.core.invoke({json.dumps(command)},{json.dumps(args or {})}).then(v=>done({{value:v}})).catch(e=>done({{failure:String(e)}}));','args':[]})
def check(name):passed.append(name);print('PASS',a.language,name,flush=True)
def screenshot(name): (folder/(name+'.png')).write_bytes(base64.b64decode(request('/screenshot')))
def main():
 poll('return document.querySelector("#power")!==null||document.querySelector("[data-page=home]")!==null;')
 if not js('return document.querySelector("#power")!==null;'):click('[data-page="home"]')
 assert js('return document.documentElement.lang;')==a.language;check('OS language selection')
 clean=native('snapshot')['value']['preferences'];clean['activity_until']=0;clean['zones']=[z for z in clean['zones'] if z['suffix']!='gui-private-'+a.language]
 result=native('configure',{'preferences':clean});assert 'failure' not in result,result
 assert 'KORBEN DNS' in js('return document.body.innerText;');screenshot('home');check('Branded home renders in installed app')
 if js('return document.querySelector("#power").getAttribute("aria-checked");')=='true':
  assert js('document.querySelector("#power").click();return document.querySelector("#power").getAttribute("aria-busy");')=='true';check('Immediate pending feedback on disable');poll('return document.querySelector("#power")?.getAttribute("aria-busy")==="false"&&document.querySelector("#power").getAttribute("aria-checked")==="false";')
 assert js('document.querySelector("#power").click();return document.querySelector("#power").getAttribute("aria-busy");')=='true';check('Immediate pending feedback on enable');poll('return document.querySelector("#power")?.getAttribute("aria-busy")==="false"&&document.querySelector("#power").getAttribute("aria-checked")==="true";',60)
 click('[data-page="general"]');poll('return document.querySelector(".settings")!==null;');check('Settings cog opens actual settings');screenshot('general')
 for page in ['domains','filters','activity','help']:
  click('[data-page="'+page+'"]');poll('return document.querySelector("[aria-current=page]")?.dataset.page==="'+page+'";');screenshot(page)
 check('All five settings sections render')
 assert not js('return document.querySelector("[data-page=doh]")!==null;');check('DoH setup is hidden')
 click('[data-page="domains"]');click('#new-zone');fill('#zone-input','info');click('#modal-submit')
 poll('return document.querySelector("#form-hint").innerText.includes("'+('publique' if a.language=='fr' else 'public')+'");')
 if a.language=='en':assert 'publique' not in js('return document.querySelector("#form-hint").innerText;')
 assert js('return document.querySelector("#dialog").open;');click('#modal-cancel');check('Public extension refused inline in OS language')
 click('[data-page="domains"]');click('#new-zone');fill('#zone-input','gui-private-'+a.language);click('#modal-submit');poll('return !document.querySelector("#dialog").open;')
 index=js('return [...document.querySelectorAll(".zone")].findIndex(z=>z.innerText.includes("gui-private-'+a.language+'"));')
 click('[data-add-record="'+str(index)+'"]');fill('#host-input','nas');fill('#ip-input','192.168.5.9');click('#modal-submit');poll('return !document.querySelector("#dialog").open;');check('Create private extension and service through UI')
 click('[data-add-record="'+str(index)+'"]');fill('#host-input',' NAS. ');fill('#ip-input','192.168.5.9');assert js('return document.querySelector("#modal-submit").disabled;');assert js('return document.querySelector("#form-hint").innerText.length>0;');screenshot('duplicate');click('#modal-cancel');check('Duplicate refused inline before saving')
 click('[data-page="activity"]');click('#recording');poll('return document.querySelector("#recording").getAttribute("aria-checked")==="true"&&!document.querySelector("#recording").disabled;')
 subprocess.run(['/opt/korben-dns/bin/dns-personnel','probe','--port','53','--name','nas.gui-private-'+a.language,'--type','A'],check=True,capture_output=True)
 poll('return document.querySelector(".activity-table")?.innerText.includes("nas.gui-private-'+a.language+'");');screenshot('activity-live');check('Real DNS replies appear in activity')
 click('#recording');poll('return document.querySelector("#recording").getAttribute("aria-checked")==="false";')
 click('[data-page="home"]');click('#test');poll('return document.querySelector(".result")?.innerText.includes("KORBEN DNS");');check('OS DNS route confirmed through interface')
 click('[data-page="general"]');click('[data-page="domains"]');click('[data-remove-zone="'+str(index)+'"]');click('#modal-submit');poll('return !document.querySelector("#dialog").open;');check('Remove private extension without global error')
 (folder/'results.json').write_text(json.dumps({'passed':len(passed),'language':a.language,'tests':passed},indent=2)+'\n')
 print(json.dumps({'passed':len(passed),'language':a.language}))
if __name__=='__main__':main()
