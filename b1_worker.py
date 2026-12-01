#!/usr/bin/env python3
import os, json, socket, platform, hashlib, subprocess, time, shutil

def read_file_first_line(path):
    try:
        with open(path, 'r') as f:
            return f.readline().strip()
    except Exception:
        return ''

def read_meminfo():
    mem = {}
    try:
        with open('/proc/meminfo') as f:
            for line in f:
                parts = line.split(':')
                if len(parts) == 2:
                    key = parts[0].strip()
                    val = parts[1].strip().split()[0]
                    mem[key] = int(val)
    except Exception:
        pass
    return mem

def read_boot_id():
    try:
        with open('/proc/sys/kernel/random/boot_id') as f:
            return f.read().strip()
    except Exception:
        return ''

def get_uptime():
    try:
        with open('/proc/uptime') as f:
            return float(f.read().split()[0])
    except Exception:
        return 0.0

def get_tailscale_ip():
    try:
        out = subprocess.check_output(['tailscale', 'ip', '-4'], text=True).strip()
        return out if out else 'unknown'
    except Exception:
        return 'unknown'

def main():
    nonce = os.getenv('NONCE')
    hostname = socket.gethostname()
    # os_release
    name = ''
    version = ''
    try:
        with open('/etc/os-release') as f:
            for line in f:
                if line.startswith('NAME='):
                    name = line.split('=',1)[1].strip().strip('"')
                elif line.startswith('VERSION='):
                    version = line.split('=',1)[1].strip().strip('"')
    except Exception:
        pass
    os_release = f"{name} {version}".strip()
    kernel = platform.release()
    boot_id = read_boot_id()
    uptime_sec = get_uptime()
    total_bytes = shutil.disk_usage('/').total
    free_bytes = shutil.disk_usage('/').free
    meminfo = read_meminfo()
    mem_total_kb = meminfo.get('MemTotal', 0)
    mem_avail_kb = meminfo.get('MemAvailable', 0)
    utc_ts = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    # nonce hash
    concat = f"{nonce}|{hostname}|{boot_id}|{utc_ts}" if nonce else ''
    nonce_hash = hashlib.sha256(concat.encode()).hexdigest() if concat else ''
    telemetry = {
        "hostname": hostname,
        "os_release": os_release,
        "kernel": kernel,
        "boot_id": boot_id,
        "uptime_sec": uptime_sec,
        "disk_bytes": total_bytes,
        "mem_total_kb": mem_total_kb,
        "mem_avail_kb": mem_avail_kb,
        "utc_ts": utc_ts,
        "nonce_hash": nonce_hash,
        "tailscale_ip": get_tailscale_ip(),
        "disk_free_bytes": free_bytes,
        "ram_total_bytes": mem_total_kb * 1024,
    }
    print(json.dumps(telemetry, ensure_ascii=False))

if __name__ == "__main__":

    main()
