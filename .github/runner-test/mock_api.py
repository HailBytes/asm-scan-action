"""Temporary stand-in for the ASM API, used only by the runner test workflow."""
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

FINDING = {'ruleId': 'R1', 'level': 'error',
           'properties': {'severity': 'critical'}}


def sarif(results):
    return {'version': '2.1.0', 'runs': [
        {'tool': {'driver': {'name': 'mock'}}, 'results': results}]}


class Handler(BaseHTTPRequestHandler):
    def _reply(self):
        self.rfile.read(int(self.headers.get('Content-Length') or 0))
        status, body = 200, {'ok': True}
        if 'initiate-scan' in self.path:
            body = {'scan_id': 7}
        elif '/live/' in self.path:
            body = {'is_terminal': True, 'scan_status': 2}
        elif 'previous_scan' in self.path:
            status = 404
        elif 'export' in self.path:
            # api-url ".../critical" returns one blocking finding.
            body = sarif([FINDING] if self.path.startswith('/critical') else [])
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_GET = do_POST = _reply


ThreadingHTTPServer(('0.0.0.0', 8765), Handler).serve_forever()
