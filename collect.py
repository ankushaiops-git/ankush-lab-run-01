#!/usr/bin/env python3
import os, json, subprocess, datetime, urllib.request, sys
from pathlib import Path

# Constants
RECORDS_ROOT = Path('/Volumes/Extreme/BibiMini/brain/records')
TAILSCALE_CMD = ['/Applications/Tailscale.app/Contents/MacOS/Tailscale', 'status', '--json']
OLLAMA_URL = 'http://100.117.26.58:11434/api/tags'
SCHEMA_PATH = Path('schema.json')
OUTPUT_JSON = Path('fleet_state.json')

def rfc3339_now():
    return datetime.datetime.utcnow().replace(microsecond=0).isoformat() + 'Z'

def compute_records():
    # Walk top-level directories under RECORDS_ROOT
    top_entries = []
    total_files = total_dirs = total_bytes = 0
    for top_dir in [p for p in RECORDS_ROOT.iterdir() if p.is_dir()]:
        files = dirs = bytes_sum = 0
        for root, subdirs, filenames in os.walk(top_dir, followlinks=False):
            # Count subdirectories below top_dir (including first level)
            dirs += len(subdirs)
            # Count files
            files += len(filenames)
            for f in filenames:
                try:
                    fp = Path(root) / f
                    bytes_sum += fp.stat().st_size
                except Exception:
                    pass
        entry = {
            'name': top_dir.name,
            'files': files,
            'dirs': dirs,
            'bytes': bytes_sum,
        }
        top_entries.append(entry)
        total_files += files
        total_dirs += dirs
        total_bytes += bytes_sum
    records = {
        'root': str(RECORDS_ROOT),
        'top_level': top_entries,
        'totals': {'files': total_files, 'dirs': total_dirs, 'bytes': total_bytes},
    }
    return records

def get_tailscale_nodes():
    try:
        out = subprocess.check_output(TAILSCALE_CMD, text=True)
        data = json.loads(out)
    except Exception as e:
        print(f"Error fetching Tailscale status: {e}", file=sys.stderr)
        sys.exit(1)
    # Map of desired names to IPs
    mapping = {
        'bbwm1': '100.121.176.85',
        'bbra1': '100.117.26.58',
        'bbrb1': '100.126.252.5',
        'bbww1': '100.105.116.36',
    }
    nodes = []
    peers = data.get('Peers', [])
    # Find self node info (maybe under 'Self')
    self_info = data.get('Self', {})
    for name, ip in mapping.items():
        online = False
        # Check self first
        if ip == self_info.get('TailscaleIPs', [None])[0]:
            online = self_info.get('Online', False)
        else:
            # Search peers list for matching IP
            for p in peers:
                if ip in p.get('TailscaleIPs', []):
                    online = p.get('Online', False)
                    break
        nodes.append({
            'name': name,
            'tailscale_ip': ip,
            'online': online,
            'probed_at': rfc3339_now(),
        })
    return nodes

def get_ollama_tags():
    try:
        with urllib.request.urlopen(OLLAMA_URL) as resp:
            data = json.load(resp)
    except Exception as e:
        print(f"Error fetching Ollama tags: {e}", file=sys.stderr)
        sys.exit(1)
    # Expect data['models'] list of dicts with 'name'
    models = []
    for m in data.get('models', []):
        name = m.get('name')
        if name:
            models.append(name)
    return models

def main():
    records = compute_records()
    nodes = get_tailscale_nodes()
    a1_models = get_ollama_tags()
    fleet_state = {
        'generated_at': rfc3339_now(),
        'nodes': nodes,
        'a1_models': a1_models,
        'records': records,
        'b1_worker': None,
    }
    # Write JSON
    OUTPUT_JSON.write_text(json.dumps(fleet_state, indent=2))
    # Validate against schema
    try:
        import jsonschema
        schema = json.loads(SCHEMA_PATH.read_text())
        jsonschema.validate(instance=fleet_state, schema=schema)
        validation_result = 'VALID'
    except Exception as e:
        validation_result = f'INVALID: {e}'
    # Print evidence
    totals = records['totals']
    print('Record totals: files={files}, dirs={dirs}, bytes={bytes}'.format(**totals))
    print('JSONSchema validation:', validation_result)

if __name__ == '__main__':
    main()
