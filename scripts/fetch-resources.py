#!/usr/bin/env python3
"""Fetch versioned discovery data; verify before replacing local resources."""
import hashlib
import json
import pathlib
import subprocess

ROOT = pathlib.Path(__file__).resolve().parent.parent / 'resources'
ROOT.mkdir(exist_ok=True)

def fetch(url):
    return subprocess.check_output(['curl', '-fsSL', '--retry', '3', '--max-time', '90', url])

raw = fetch('https://raw.githubusercontent.com/DictionaryHouse/Subdomain_List/master/subdomains-10000.txt')
expected = '67915c7cd3d824b31d9df85fedaa4403b5dec5e842348753c61518ddba207f5d'
assert hashlib.sha256(raw).hexdigest() == expected, 'Upstream dictionary changed: review before updating lock'
(ROOT / 'subdomains-10000.txt').write_bytes(raw)
license_data = fetch('https://raw.githubusercontent.com/DictionaryHouse/Subdomain_List/master/LICENSE')
(ROOT / 'DictionaryHouse-LICENSE').write_bytes(license_data)

revision = 'd9965ad9db62968ff7ae4c932d29376b8af4e4b4'
raw = fetch(f'https://raw.githubusercontent.com/nmap/nmap/{revision}/nmap-services')
ports = {}
for line in raw.decode().splitlines():
    fields = line.split('#')[0].split()
    if len(fields) < 3 or not fields[1].endswith('/tcp'):
        continue
    port = int(fields[1].split('/')[0])
    if 1 <= port <= 65535:
        ports[port] = max(float(fields[2]), ports.get(port, -1))
ranked = sorted(ports, key=lambda p: (-ports[p], p))[:1000]
assert len(set(ranked)) == 1000
content = (','.join(map(str, sorted(ranked))) + '\n').encode()
(ROOT / 'nmap-top1000-tcp.txt').write_bytes(content)
(ROOT / 'manifest.json').write_text(json.dumps({
    'dictionary': {'url': 'https://github.com/DictionaryHouse/Subdomain_List', 'git_blob': '22479af46f439008ade8f00e5704be38b245c7c6', 'sha256': expected},
    'ports': {'source': f'https://github.com/nmap/nmap/blob/{revision}/nmap-services', 'source_sha256': hashlib.sha256(raw).hexdigest(), 'sha256': hashlib.sha256(content).hexdigest(), 'count': 1000, 'selection': 'TCP frequency descending; equal frequencies sorted by numeric port'}
}, indent=2) + '\n')
print('Verified dictionary and generated 1000 unique TCP ports; manifest written.')
