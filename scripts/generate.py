#!/usr/bin/env python3
"""Fail-closed, deterministic Shadowrocket builder; Python standard library only."""
import argparse
import hashlib
import ipaddress
import json
from pathlib import Path
import re
import time
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
REPO = 'alarmbocker-coder/roscomvpn-shadowrocket'
UPSTREAM = 'hydraponique/roscomvpn-geosite'
# Deliberately exclude global IP checkers and shared international platforms/banks.
EXCLUDE = frozenset('ipify.org checkip.amazonaws.com ifconfig.me api.sypexgeo.net ipapi.is iplocate.io ip.sb showip.net tilda.cc mizuhogroup.com ubs.com'.split())
TLDS = 'ru su xn--p1ai xn--p1acf xn--80adxhks xn--d1acj3b moscow'.split()
LOCAL_DOMAINS = 'localhost local lan localdomain home.arpa internal'.split()
LOCAL_NETS = '10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16 224.0.0.0/4 255.255.255.255/32 ::1/128 fc00::/7 fe80::/10 ff00::/8'.split()
SERVICES = '''yandex.com yandex.net yandex-team.ru yastatic.net yadi.sk go.yandex
vk.com vk.me vkuseraudio.net vkuserphoto.ru userapi.com vk-cdn.net vk-portal.net
mycdn.me mail.ru imgsmail.ru 2gis.com avito.com avito.st
ivi.tv author.today championat.com tank-online.com sberbank.com sberdevices.ru
yandex-bank.net yandexcloud.net yastat.net yandex.cloud turbopages.org
vkuseraudio.com vkuservideo.com vkuservideo.net vkuserlive.net vkuser.net vk.cc
vk-cdn.me vk-apps.com vkmessenger.com vkmessenger.app vkgo.app
emias.info 1cfresh.com 1internet.tv 5post.market bronevik.com chizhik.club
edadeal.io gazprombank.tech moex.com netmonet.co okko.tv okko.sport
ozonusercontent.com tbank-online.com tochka.com whoosh.bike timeweb.com
lenta.com fix-price.com tamtam.chat trbcdn.net x5static.net youla.io
'''.split()

def get(url):
    for attempt in range(3):
        try:
            request = urllib.request.Request(url, headers={'User-Agent': 'roscomvpn-shadowrocket-builder'})
            with urllib.request.urlopen(request, timeout=30) as response:
                data = response.read(2_000_001)
            if not data or len(data) > 2_000_000:
                raise ValueError('empty or oversized source')
            return data.decode('utf-8', errors='strict')
        except (OSError, ValueError):
            if attempt == 2:
                raise
            time.sleep(2 ** attempt)

def domain(value):
    value = value.encode('idna').decode('ascii').lower()
    if len(value) > 253 or not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', p) for p in value.split('.')):
        raise ValueError(f'invalid domain: {value!r}')
    return value

def parse(text):
    """Strict subset: never silently discard unknown syntax, regex or includes."""
    result = set()
    for raw in text.splitlines():
        line = raw.split('#', 1)[0].strip()
        if not line:
            continue
        kind, sep, value = line.partition(':')
        if not sep:
            kind, value = 'domain', line
        if kind not in ('domain', 'full'):
            raise ValueError(f'unsupported upstream syntax: {line}')
        result.add(('DOMAIN' if kind == 'full' else 'DOMAIN-SUFFIX', domain(value)))
    if len(result) < 30:
        raise ValueError('category-ru is empty or unexpectedly small')
    if len(result) > 10000:
        raise ValueError('category-ru unexpectedly large')
    if ('DOMAIN-SUFFIX', 'sber.world') not in result:
        raise ValueError('missing category-ru sentinel')
    return sorted(result)

def refresh(root=ROOT, fetch=get):
    sha = json.loads(fetch(f'https://api.github.com/repos/{UPSTREAM}/commits/master'))['sha']
    if not re.fullmatch('[0-9a-f]{40}', sha):
        raise ValueError('invalid upstream commit')
    url = f'https://raw.githubusercontent.com/{UPSTREAM}/{sha}/data/category-ru'
    text = fetch(url)
    rules = parse(text)
    old = root / 'sources/category-ru.txt'
    if old.exists():
        old_rules = parse(old.read_text())
        if len(rules) < len(old_rules) * .8 or len(rules) > len(old_rules) * 2:
            raise ValueError('suspicious category size change; manual review required')
        if rules == old_rules:
            return {}
    return {'sources/category-ru.txt': text,
            'sources/lock.json': json.dumps({'url': url, 'sha256': hashlib.sha256(text.encode()).hexdigest()}, indent=2) + '\n'}

def build(text):
    category = [(kind, name) for kind, name in parse(text) if not any(name == x or name.endswith('.' + x) for x in EXCLUDE)]
    domains = sorted(set(category + [('DOMAIN-SUFFIX', domain(x)) for x in TLDS + SERVICES + ['inappstory.ru', 'gpnbonus.ru']]))
    # Collapse suffixes only when a parent suffix already covers them.
    suffixes = {name for kind, name in domains if kind == 'DOMAIN-SUFFIX'}
    domains = [(kind, name) for kind, name in domains if not any('.'.join(name.split('.')[i:]) in suffixes for i in range(1, len(name.split('.'))))]
    local = [f'DOMAIN-SUFFIX,{x},DIRECT' for x in LOCAL_DOMAINS]
    for cidr in LOCAL_NETS:
        net = ipaddress.ip_network(cidr)
        local.append(f'IP-CIDR{"6" if net.version == 6 else ""},{net},DIRECT,no-resolve')
    rules = local + [f'{kind},{name},DIRECT' for kind, name in domains] + ['GEOIP,RU,DIRECT', 'FINAL,PROXY']
    conf = f'''# Generated by scripts/generate.py. Do not edit; see README.md.
[General]
bypass-system = false
ipv6 = true
prefer-ipv6 = false
private-ip-answer = true
# DIRECT domains use network DNS, including local names; proxy/GeoIP lookups use DoH through PROXY.
dns-direct-system = true
dns-direct-fallback-proxy = false
dns-fallback-system = false
dns-server = https://1.1.1.1/dns-query#proxy
fallback-dns-server = https://8.8.8.8/dns-query#proxy
# Bootstrap of the selected proxy hostname must not depend on that proxy.
proxy-dns-server = system
hijack-dns = :53
udp-policy-not-supported-behaviour = REJECT
update-url = https://raw.githubusercontent.com/{REPO}/main/roscomvpn.conf

[Rule]
''' + '\n'.join(rules) + '\n'
    validate(conf)
    return {'roscomvpn.conf': conf, 'lists/category-ru.list': '# Filtered category-ru; inactive compatibility file. See README.\n' + '\n'.join(f'{kind},{name}' for kind, name in category) + '\n'}

def validate(conf):
    rules = conf.split('[Rule]\n', 1)[1].splitlines()
    if rules[-1] != 'FINAL,PROXY' or sum(x.startswith('FINAL,') for x in rules) != 1:
        raise ValueError('FINAL must be unique and last')
    if len(rules) != len(set(rules)):
        raise ValueError('duplicate rules')
    for line in rules:
        parts = line.split(',')
        kind = parts[0]
        if kind in ('DOMAIN', 'DOMAIN-SUFFIX'):
            if len(parts) != 3 or parts[-1] != 'DIRECT' or domain(parts[1]) != parts[1]:
                raise ValueError(line)
        elif kind in ('IP-CIDR', 'IP-CIDR6'):
            net = ipaddress.ip_network(parts[1])
            if len(parts) != 4 or parts[2:] != ['DIRECT', 'no-resolve'] or net.version != (6 if kind == 'IP-CIDR6' else 4):
                raise ValueError(line)
        elif line not in ('GEOIP,RU,DIRECT', 'FINAL,PROXY'):
            raise ValueError(line)

def generate(root=ROOT, online=False, check=False, fetch=get):
    pending = refresh(root, fetch) if online else {}
    text = pending.get('sources/category-ru.txt', (root / 'sources/category-ru.txt').read_text() if (root / 'sources/category-ru.txt').exists() else '')
    lock = json.loads(pending.get('sources/lock.json', (root / 'sources/lock.json').read_text() if (root / 'sources/lock.json').exists() else '{}'))
    if hashlib.sha256(text.encode()).hexdigest() != lock.get('sha256'):
        raise ValueError('snapshot checksum mismatch')
    pending.update(build(text))
    # All downloads, integrity checks and builds succeed before any file is touched.
    for name, content in pending.items():
        path = root / name
        if not path.exists() or path.read_text() != content:
            if check:
                raise ValueError(f'stale generated file: {name}')
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
            print(f'Updated {name}')

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--refresh', action='store_true', help='fetch required sources at an immutable commit')
    parser.add_argument('--check', action='store_true', help='offline reproducibility check; write nothing')
    args = parser.parse_args()
    generate(online=args.refresh, check=args.check)
