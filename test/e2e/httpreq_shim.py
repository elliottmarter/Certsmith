# Bridges lego's httpreq DNS provider to pebble-challtestsrv's management API.
import json, urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
class H(BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        if self.path == '/present':
            req = {'host': body['fqdn'], 'value': body['value']}; ep = '/set-txt'
        else:
            req = {'host': body['fqdn']}; ep = '/clear-txt'
        urllib.request.urlopen(urllib.request.Request('http://127.0.0.1:8055' + ep, json.dumps(req).encode(), {'Content-Type': 'application/json'}))
        self.send_response(200); self.end_headers()
    def log_message(self, *a): pass
HTTPServer(('127.0.0.1', 9099), H).serve_forever()
