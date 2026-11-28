import base64
import csv
import io
import json
import ipaddress
import re
import shlex
import urllib.request
from collections import Counter, defaultdict
from pathlib import Path

API = 'https://www.vpngate.net/api/iphone/'
CIPHERS = {'AES-128-GCM', 'AES-256-GCM', 'AES-128-CBC', 'AES-256-CBC', 'CHACHA20-POLY1305'}
AUTHS = {'MD5', 'SHA1', 'SHA256', 'SHA384', 'SHA512'}
# Only accept directives whose effect is mapped or deliberately handled by Mihomo routing.
ALLOWED = set('client tls-client dev proto remote resolv-retry nobind persist-key persist-tun cipher auth data-ciphers data-ciphers-fallback comp-lzo verb mute ping ping-restart tran-window key-direction auth-user-pass connect-retry connect-retry-max connect-timeout remote-random sndbuf rcvbuf auth-nocache pull explicit-exit-notify'.split())

def require(ok, reason):
    if not ok:
        raise ValueError(reason)

def cipher(value):
    value = value.upper()
    return 'AES-128-CBC' if value == 'AES-CBC' else value

def parse(row):
    raw = base64.b64decode(row['OpenVPN_ConfigData_Base64'], validate=True).decode('utf-8-sig')
    blocks = {}
    def take(m):
        tag = m[1].lower()
        require(tag in {'ca','cert','key','tls-auth','tls-crypt','tls-crypt-v2'} and tag not in blocks, 'unsupported inline block')
        blocks[tag] = m[2].strip()
        return '\n'
    plain = re.sub(r'<([\w-]+)>\s*(.*?)\s*</\1>', take, raw, flags=re.S|re.I)
    opts = defaultdict(list)
    for line in plain.splitlines():
        line = line.strip()
        if not line or line.startswith(('#',';')):
            continue
        parts = shlex.split(line, comments=True)
        if parts:
            require(parts[0] in ALLOWED, 'unsupported directive: '+parts[0])
            opts[parts[0]].append(parts[1:])
    def get(k, default=None):
        return opts[k][0][0] if opts.get(k) and opts[k][0] else default
    require(get('dev','tun') == 'tun', 'not tun')
    require('ca' in blocks and 'BEGIN CERTIFICATE' in blocks['ca'], 'missing CA')
    require(sum(k in blocks for k in ('tls-auth','tls-crypt','tls-crypt-v2')) <= 1, 'conflicting TLS keys')
    require(('cert' in blocks) == ('key' in blocks), 'incomplete certificate pair')
    require(not ('auth-user-pass' in opts and 'cert' in blocks), 'combined authentication')
    require('cert' in blocks or 'auth-user-pass' in opts, 'missing authentication')
    if 'auth-user-pass' in opts:
        require(not opts['auth-user-pass'][0], 'external credentials')
        blocks.update(username='vpn', password='vpn')
    c = cipher(get('cipher','BF-CBC'))
    a = get('auth','SHA1').upper()
    require(c in CIPHERS and a in AUTHS, 'unsupported cipher/auth')
    common = dict(type='openvpn', dev='tun', cipher=c, auth=a, udp=True, **blocks)
    for k in ('data-ciphers','data-ciphers-fallback'):
        if k in opts:
            values = [cipher(x) for x in get(k).split(':')]
            require(all(x in CIPHERS for x in values), 'unsupported negotiated cipher')
            require(k != 'data-ciphers-fallback' or len(values)==1, 'invalid fallback')
            common[k] = values if k == 'data-ciphers' else values[0]
    for k in ('ping','ping-restart','tran-window'):
        if k in opts:
            common[k] = int(get(k))
            require(common[k] >= 0, 'negative timer')
    if 'key-direction' in opts:
        require('tls-auth' in blocks and get('key-direction') in ('0','1'), 'invalid key direction')
        common['key-direction'] = get('key-direction')
    if 'comp-lzo' in opts:
        common['comp-lzo'] = get('comp-lzo','adaptive')
        require(common['comp-lzo'] in ('yes','no','adaptive'), 'unsupported compression')
    require(bool(opts.get('remote')), 'no remote')
    country = row.get('CountryShort','XX').upper()
    country = country if re.fullmatch('[A-Z]{2}',country) else 'XX'
    result = []
    for remote in opts['remote']:
        require(1 <= len(remote) <= 3, 'invalid remote')
        server = remote[0]
        ip = ipaddress.ip_address(row['IP'])
        require(ip.is_global, 'nonpublic IP')
        # VPN Gate hostnames may be dynamic; use the advertised public IP for hostname remotes.
        try:
            addr = ipaddress.ip_address(server)
        except ValueError:
            require(bool(re.fullmatch(r'[A-Za-z0-9.-]+', server)) and not re.fullmatch(r'[0-9.]+',server), 'invalid remote host')
        else:
            require(addr == ip, 'remote IP mismatch')
        server = str(ip)
        port = int(remote[1]) if len(remote)>1 else 1194
        require(1 <= port <= 65535, 'invalid port')
        proto = remote[2] if len(remote)>2 else get('proto','udp')
        proto = {'tcp-client':'tcp','tcp4-client':'tcp','tcp4':'tcp','udp4':'udp'}.get(proto,proto)
        require(proto in ('tcp','udp'), 'unsupported transport')
        result.append(dict(common, name=f'{country} | {server} | {proto.upper()}:{port}', server=server, port=port, proto=proto))
    return result

def convert(text):
    lines = text.splitlines()
    start = next(i for i,x in enumerate(lines) if x.startswith('#HostName,'))
    rows = csv.DictReader(io.StringIO('\n'.join([lines[start][1:]] + [x for x in lines[start+1:] if not x.startswith('*')])))
    nodes = {}
    rejected = Counter()
    for row in rows:
        try:
            for p in parse(row):
                nodes.setdefault(p['name'],p)
        except (ValueError, KeyError, TypeError) as e:
            rejected[str(e).split('\n')[0][:100]] += 1
    proxies = sorted(nodes.values(), key=lambda p:p['name'])
    print(f'Candidates: {len(proxies)}; rejected rows: {sum(rejected.values())}; reasons: {dict(rejected)}')
    require(bool(proxies), 'No compatible candidates; previous subscription preserved')
    countries = defaultdict(list)
    for p in proxies:
        countries[p['name'][:2]].append(p['name'])
    names = [p['name'] for p in proxies]
    groups = [{'name':'VPNGate','type':'select','proxies':['AUTO','DIRECT']+list(countries)+names}, {'name':'AUTO','type':'url-test','proxies':names,'url':'https://www.gstatic.com/generate_204','interval':600,'lazy':True}]
    groups += [{'name':k,'type':'select','proxies':v} for k,v in countries.items()]
    return {'allow-lan':False,'mode':'rule','log-level':'info','proxies':proxies,'proxy-groups':groups,'rules':['MATCH,VPNGate']}

def main():
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument('--input', type=Path, help='Offline CSV fixture')
    ap.add_argument('--output', type=Path, default=Path('sub.yaml'))
    args = ap.parse_args()
    if args.input:
        text = args.input.read_text(encoding='utf-8-sig')
    else:
        req = urllib.request.Request(API, headers={'User-Agent':'VPNGate-Bettbox/1.0'})
        with urllib.request.urlopen(req, timeout=45) as res:
            text = res.read(30_000_001)
        require(len(text)<=30_000_000, 'response too large')
        text = text.decode('utf-8-sig')
    config = convert(text)
    tmp = args.output.with_suffix('.tmp')
    tmp.write_text(json.dumps(config, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')
    tmp.replace(args.output)

if __name__ == '__main__':
    main()
