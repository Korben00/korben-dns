#!/usr/bin/env python3
"""Local publication guard. Complement with an offline secret scanner."""
from pathlib import Path
import hashlib
import os
import re
import string
import subprocess
import unicodedata

ROOT=Path(__file__).resolve().parents[1]
forbidden={'state','target','dist','evidence','stage','node_modules','vendor-build','.runtime','.claude','.codex','.agents'}
patterns=[rb'-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----',
          rb'github_pat_[A-Za-z0-9_]{30,}',rb'gh[pousr]_[A-Za-z0-9]{30,}',
          rb'AKIA[0-9A-Z]{16}',b'-----BEGIN '+rb'ENCRYPTED PRIVATE KEY-----']
# Internal references, in each file and in its path. Bracketed letters keep this file from matching itself.
internal=[(rb'(?i)drop[b]ox','synced folder'),
          # Any home folder except /Users/_korbendns, the directory record of the engine
          # system account, also with repeated or escaped separators and non-ASCII names.
          # A bare /Users/ names nobody and passes.
          (rb'[\\/]Users[\\/]+(?!_korbendns(?![\w.-]))[\w.\x80-\xff-]','personal home path')]
# Private names, kept out of this public file as SHA-256 digests of one token or of two or
# three neighbouring tokens joined. A token is a run of Unicode letters and digits, read
# after UTF-8 decoding, NFC normalization and casefolding: case, spaces, hyphens,
# underscores, apostrophes and line breaks between the words make no difference.
# A text file is also cut into parts where a lowercase letter meets an uppercase one or a
# letter meets a digit, before casefolding, and one to three neighbouring parts are hashed
# the same way. A binary file, one with a NUL byte, joins two tokens only across one to
# three ASCII spaces, tabs, line breaks or punctuation marks or a typographic apostrophe:
# in compressed data, short runs of letters would otherwise spell a name by chance.
private={'27d59029b29c7577c51030ff765a5b6cd773785dbbf1c5ed62823f4c5a6c06da','76edc34102181d74b1ba3977dd217ea313409b0e1eb6072aa5091c9b36cacceb',
         'a634154fa7ddff16f100e121d571e6d51c55f1668162d3f03f36c8fe03a6fd80','babcca33413c5f35a3f9e77a049c2ef5d58da4053b98ee6533c6bf5a5edb9ce8',
         'bce0c5d8a02731027ac2b081037581a2cf7aa309053b392505d0c3f2bbf6e836','d2f14029f778c21c619b29511f784f1c24ca44c3a809c35febef136658fc7850',
         'dbde6e431edd7f4672f039680c58d4a0b59bff2dacfa25d63a228ba2ce392bd1'}
separators=frozenset(' \t\n\r'+string.punctuation+'’')
# Targeted exceptions: a match passes only inside one of the exact snippets listed for its file.
allowed={
    # Build guards that refuse workspaces and native artifacts naming the synced folder.
    'prototypes/dns-personnel-macos/scripts/portable_deps.py':[b"'Drop"+b"box' in str(path)",b"b'Drop"+b"box' in data"],
}
def listed(root):
    """Tracked files and untracked ones that are not ignored, once each, in path order."""
    out=subprocess.check_output(['git','--no-optional-locks','ls-files','-z','--cached','--others','--exclude-standard'],cwd=root)
    return sorted(set(map(os.fsdecode,filter(None,out.split(b'\0')))))
def pieces(word):
    """Bounds of the parts of a token, cut where a lowercase letter meets an uppercase one or a letter a digit."""
    edges=[0]+[i for i in range(1,len(word)) if word[i-1].islower() and word[i].isupper() or word[i-1].isalpha()!=word[i].isalpha()]+[len(word)]
    return list(zip(edges,edges[1:]))
def starts(text,binary,digests):
    """Starts of the private names in text, in order and once each."""
    tokens=[];parts=[];near=set();end=0
    for m in re.finditer(r'[^\W_]+',text):
        start,word=m.start(),m.group()
        # The last field tells whether the token may be joined to the previous one.
        tokens.append((start,word.casefold(),not binary or 0<start-end<4 and set(text[end:start])<=separators));end=m.end()
        if binary:continue
        # Lowercase, uppercase and capitalized words and decimal numbers have no cut.
        if word.isalpha() and (word.islower() or word.isupper() or word[1:].islower()) or word.isdecimal():parts.append(tokens[-1]);continue
        bounds=pieces(word)
        # Joined parts differ from joined tokens only near a token that was cut.
        if len(bounds)>1:near.update(range(max(len(parts)-2,0),len(parts)+len(bounds)))
        parts.extend((start+a,word[a:b].casefold(),True) for a,b in bounds)
    found=set();seen={}
    for run,indices in (tokens,range(len(tokens))),(parts,near):
        for i in indices:
            joined=''
            for k,(_,word,linked) in enumerate(run[i:i+3]):
                if k and not linked:break
                joined+=word
                # Each distinct join is hashed once.
                if joined not in seen:seen[joined]=hashlib.sha256(joined.encode()).hexdigest() in digests
                if seen[joined]:found.add(run[i][0]);break
    return sorted(found)
def matches(name,data,digests=private):
    """Line and label of each internal reference in data, with the exceptions listed for name."""
    spans=[m.span() for snippet in allowed.get(name,[]) for m in re.finditer(re.escape(snippet),data)]
    for pattern,label in internal:
        for match in re.finditer(pattern,data):
            if not any(start<=match.start() and match.end()<=end for start,end in spans):
                yield data.count(b'\n',0,match.start())+1,label
    text=unicodedata.normalize('NFC',data.decode('utf-8','replace'))
    for start in starts(text,b'\0' in data,digests):yield text.count('\n',0,start)+1,'private name'
def references(name,data,digests=private):
    for line,label in matches(name,data,digests):yield f'{name}:{line}','internal reference: '+label
def check(root=ROOT,files=None,digests=private):
    """Return the number of files read and the findings, as (name, reason) pairs."""
    failures=[];count=0
    for name in listed(root) if files is None else files:
        file=root/name;parts=Path(name).parts
        # The path itself, from the root of the repository.
        failures.extend((name,'internal reference in file name: '+label) for _,label in matches(name,os.fsencode('/'+name),digests))
        if any(part in forbidden for part in parts) or file.name.startswith('.env') or file.suffix in {'.pem','.key','.pfx','.p12'}:
            failures.append((name,'forbidden runtime/credential file'));continue
        try:file.lstat()
        except (FileNotFoundError,NotADirectoryError):continue  # Tracked, but deleted from the working tree.
        if file.is_symlink():failures.append((name,'symbolic link'));continue
        if not file.is_file():failures.append((name,'not a regular file'));continue
        data=file.read_bytes();count+=1
        if any(re.search(pattern,data) for pattern in patterns):failures.append((name,'credential/private-key format'))
        failures.extend(references(name,data,digests))
    return count,failures
def main(root=ROOT):
    count,failures=check(root)
    # A name that is not valid UTF-8 prints with its undecodable bytes escaped.
    for name,reason in failures:print('FAIL',name.encode(errors='backslashreplace').decode(),reason)
    print('Source files checked:',count,'findings:',len(failures))
    return bool(failures)
if __name__=='__main__':raise SystemExit(main())
