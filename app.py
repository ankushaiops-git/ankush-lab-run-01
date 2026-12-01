#!/usr/bin/env python3
import os, sys, json, urllib.request, subprocess, pathlib, time, datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn

# Config defaults
DEFAULT_HOST = os.getenv('ATLAS_HOST', '100.121.176.85')
DEFAULT_PORT = int(os.getenv('ATLAS_PORT', '8799'))
RECORDS_ROOT = pathlib.Path('/Volumes/Extreme/BibiMini/brain/records')
CATALOG_PATH = pathlib.Path('catalog_manifest.txt')

def rfc3339_now():
    return datetime.datetime.utcnow().replace(microsecond=0).isoformat() + 'Z'

def build_catalog():
    # Write catalog_manifest.txt with relpath|size|mtime_int per file, sorted LC_ALL=C
    lines = []
    exclude = {'.DS_Store', '.Spotlight-V100', '.Trashes', '.fseventsd'}
    for root, dirs, files in os.walk(RECORDS_ROOT, topdown=True, followlinks=False):
        # Exclude sidecar directories/files
        dirs[:] = [d for d in dirs if not d.startswith('._') and d not in exclude]
        for f in files:
            if f.startswith('._') or f in exclude:
                continue
            fp = pathlib.Path(root) / f
            try:
                rel = fp.relative_to(RECORDS_ROOT)
                size = fp.stat().st_size
                mtime = int(fp.stat().st_mtime)
                lines.append(f"{rel}|{size}|{mtime}")
            except Exception:
                continue
    # Sort using locale C (bytewise)
    lines.sort()
    CATALOG_PATH.write_text('\n'.join(lines) + '\n')
    return len(lines)

def load_catalog():
    if not CATALOG_PATH.is_file():
        return []
    return CATALOG_PATH.read_text().splitlines()

def paginate_records(page: int = 1, page_size: int = 100):
    page = max(1, page)
    page_size = min(100, max(1, page_size))
    lines = load_catalog()
    total = len(lines)
    start = (page - 1) * page_size
    end = start + page_size
    page_items = lines[start:end]
    records = []
    for line in page_items:
        rel, size, mtime = line.split('|')
        records.append({"relpath": rel, "size": int(size), "mtime": int(mtime)})
    return {"page": page, "page_size": page_size, "total": total, "records": records}

def get_a1_ps():
    url = 'http://100.117.26.58:11434/api/ps'
    try:
        with urllib.request.urlopen(url, timeout=5) as resp:
            data = json.load(resp)
            # Expect list of models with name/size/digest
            return data.get('models', [])
    except Exception:
        return []

# Capture server start time for uptime calculation
START_TIME = time.time()

def get_b1_telemetry():
    # Live telemetry via SSH; returns null on failure
    try:
        # Execute SSH command to read /proc/uptime
        cmd = ["ssh", "-i", os.path.expanduser("~/.ssh/bbwm1-fleet"), "spunk@192.168.1.220", "cat /proc/uptime"]
        output = subprocess.check_output(cmd, text=True, timeout=5)
        # First field is uptime seconds (float)
        uptime_str = output.split()[0]
        uptime = float(uptime_str)
        return {"uptime_sec": uptime, "generated_at": rfc3339_now()}
    except Exception:
        return None


def get_topology_status():
    try:
        out = subprocess.check_output(['/Applications/Tailscale.app/Contents/MacOS/Tailscale', 'status', '--json'], text=True)
        data = json.loads(out)
        peer_dict = data.get('Peer', {})
        peers = list(peer_dict.values()) if isinstance(peer_dict, dict) else []
        status = 'ok' if peers else 'unavailable'
        return status
    except Exception:
        return 'unavailable'

def run_collect_and_load_state():
    # Execute collect.py to regenerate fleet_state.json
    subprocess.run([sys.executable, 'collect.py'], check=False)
    try:
        with open('fleet_state.json') as f:
            state = json.load(f)
    except Exception:
        state = {}
    # Augment with required fields
    state['a1_ps'] = get_a1_ps()
    state['b1_telemetry'] = get_b1_telemetry()
    state['topology'] = {"peers_status": get_topology_status()}
    return state

class Handler(BaseHTTPRequestHandler):
    def _json_response(self, obj, code=200):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.startswith('/api/state'):
            state = run_collect_and_load_state()
            self._json_response(state)
        elif self.path.startswith('/api/records'):
            # parse query params
            from urllib.parse import parse_qs, urlparse
            qs = parse_qs(urlparse(self.path).query)
            page = int(qs.get('page', [1])[0])
            page_size = int(qs.get('page_size', [100])[0])
            resp = paginate_records(page, page_size)
            self._json_response(resp)
        elif self.path == '/' or self.path == '/index.html':
            # Simple dashboard HTML
            html = f"""
            <html><head><title>Fleet Atlas Dashboard</title></head><body>
            <h1>Fleet Atlas</h1>
            <p>Scorecard: not generated</p>
            <div id='state'></div>
            <script>
            fetch('/api/state').then(r=>r.json()).then(data=>{{
                document.getElementById('state').innerText = JSON.stringify(data, null, 2);
            }});
            </script>
            </body></html>
            """
            body = html.encode()
            self.send_response(200)
            self.send_header('Content-Type', 'text/html')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_error(404, 'Not found')

class ThreadedHTTPServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True

def main():
    # Build catalog at startup
    build_catalog()
    host = DEFAULT_HOST
    port = DEFAULT_PORT
    server = ThreadedHTTPServer((host, port), Handler)
    print(f"Starting server on {host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass

if __name__ == '__main__':
    main()
