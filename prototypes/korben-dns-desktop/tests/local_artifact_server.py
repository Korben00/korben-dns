#!/usr/bin/env python3
"""Loopback-only fixture delivery/results for the isolated Windows VM."""
from http.server import BaseHTTPRequestHandler,HTTPServer
from pathlib import Path
import argparse
import json

p=argparse.ArgumentParser();p.add_argument('--root',type=Path,required=True);p.add_argument('--run',required=True);a=p.parse_args()
class Handler(BaseHTTPRequestHandler):
 def do_PUT(self):
  if self.path.lower()!='/diagnostic/'+a.run:self.send_error(403);return
  self.do_POST()
 def do_GET(self):
  name=self.path.lstrip('/').lower()
  if name not in ['installer.exe','windows_smoke.ps1','start.ps1','diag.ps1']:self.send_error(404);return
  data=(a.root/name).read_bytes();self.send_response(200);self.send_header('Content-Length',str(len(data)));self.send_header('Content-Type','text/plain; charset=utf-8' if name.endswith('.ps1') else 'application/octet-stream');self.end_headers();self.wfile.write(data)
 def do_POST(self):
  if self.path.lower()=='/diagnostic/'+a.run:
   n=int(self.headers.get('Content-Length','0'))
   if n<=0 or n>262144:self.send_error(413);return
   (a.root/'native-diagnostic.txt').write_bytes(self.rfile.read(n));self.send_response(200);self.end_headers();self.wfile.write(b'OK');return
  if self.path!='/results':self.send_error(404);return
  n=int(self.headers.get('Content-Length','0'))
  if n<=0 or n>262144:self.send_error(413);return
  data=self.rfile.read(n)
  try:value=json.loads(data)
  except UnicodeDecodeError:value=json.loads(data.decode('cp1252'))
  if value.get('run')!=a.run:self.send_error(403);return
  (a.root/'results.json').write_text(json.dumps(value,indent=2)+'\n');self.send_response(200);self.end_headers();self.wfile.write(b'{}')
HTTPServer(('127.0.0.1',18865),Handler).serve_forever()
