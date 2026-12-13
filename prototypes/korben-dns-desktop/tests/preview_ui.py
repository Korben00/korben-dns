#!/usr/bin/env python3
"""Serve real frontend files with an explicit, test-only service fixture."""
from functools import partial
from http.server import HTTPServer, SimpleHTTPRequestHandler
from pathlib import Path

root = Path(__file__).resolve().parents[1]
class Handler(SimpleHTTPRequestHandler):
    def do_GET(self):
        if self.path in ('/', '/index.html'):
            data=(root/'ui/index.html').read_text().replace('<script type="module"', '<script src="/__test_fixture.js"></script><script type="module"').encode()
            self.send_response(200);self.send_header('Content-Type','text/html; charset=utf-8');self.end_headers();self.wfile.write(data)
        elif self.path=='/__test_fixture.js':
            self.send_response(200);self.send_header('Content-Type','text/javascript');self.end_headers();self.wfile.write((root/'tests/ui_fixture.js').read_bytes())
        else: super().do_GET()
HTTPServer(('127.0.0.1',8874),partial(Handler,directory=str(root/'ui'))).serve_forever()
