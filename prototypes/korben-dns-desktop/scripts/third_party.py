"""Collect notices for the locked Rust dependency graph, including build tools."""
import json
from pathlib import Path
import subprocess
import urllib.error
import urllib.request

PROJECT=Path(__file__).resolve().parents[1]
def collect(output, target):
    metadata=json.loads(subprocess.check_output(['cargo','metadata','--locked','--offline','--format-version','1','--filter-platform',target],cwd=PROJECT,text=True))
    used={n['id'] for n in metadata['resolve']['nodes']}
    blocks=['KORBEN DNS — third-party Rust notices\nSource archives are available at the crates.io URLs below.\nIncludes build-time dependencies for completeness.\n']
    cache={}
    for package in sorted(metadata['packages'],key=lambda p:(p['name'],p['version'])):
        if package['id'] not in used or not package.get('source'):continue
        folder=Path(package['manifest_path']).parent
        files=sorted(f for f in folder.iterdir() if f.is_file() and f.name.upper().startswith(('LICENSE','COPYING','NOTICE')))
        header='\n'+'='*72+'\n'+package['name']+' '+package['version']+'\nLicense: '+(package.get('license') or 'See upstream notice')+'\nSource: https://crates.io/api/v1/crates/'+package['name']+'/'+package['version']+'/download\nRepository: '+str(package.get('repository') or '')+'\nAuthors: '+', '.join(package.get('authors',[]))+'\n'
        texts=[f.name+'\n'+f.read_text(errors='replace') for f in files]
        if not texts and 'Apache-2.0' in (package.get('license') or ''):
            texts=['This distribution selects Apache-2.0.\n'+(PROJECT/'licenses/Apache-2.0.txt').read_text()]
        if not texts:
            vcs=json.loads((folder/'.cargo_vcs_info.json').read_text());repo=package['repository'].removesuffix('/').removesuffix('.git')
            if not repo.startswith('https://github.com/'):raise RuntimeError('Missing upstream license: '+package['name'])
            key=(repo,vcs['git']['sha1'])
            if key not in cache:
                base=repo.replace('https://github.com/','https://raw.githubusercontent.com/')+'/'+key[1]+'/'
                for name in ['LICENSE','LICENSE.txt','LICENSE.md','LICENSE-MIT','LICENSE_1_0.txt','COPYING']:
                    try:
                        with urllib.request.urlopen(base+name,timeout=20) as r:data=r.read(262145)
                        if len(data)>262144:raise RuntimeError('License exceeds size limit')
                        cache[key]=base+name+'\n'+data.decode('utf-8');break
                    except urllib.error.HTTPError as error:
                        if error.code!=404:raise
                else:
                    if package.get('license')=='MIT':
                        cache[key]='Upstream declares MIT; no standalone license file is present at this revision.\n'+(PROJECT/'packaging/MIT.txt').read_text()
                    elif package.get('license')=='MPL-2.0':
                        url='https://www.mozilla.org/media/MPL/2.0/index.txt'
                        with urllib.request.urlopen(url,timeout=20) as r:data=r.read(262145)
                        if len(data)>262144:raise RuntimeError('License exceeds size limit')
                        cache[key]=url+'\n'+data.decode('utf-8')
                    else:raise RuntimeError('Missing upstream license: '+package['name'])
            texts=[cache[key]]
        blocks.append(header+'\n\n'.join(texts))
    output.write_text('\n'.join(blocks)+'\n')
