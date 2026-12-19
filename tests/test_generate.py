import hashlib
import importlib.util
import ipaddress
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('generate', Path(__file__).resolve().parents[1] / 'scripts/generate.py')
g = importlib.util.module_from_spec(spec)
spec.loader.exec_module(g)

class BuilderTests(unittest.TestCase):
    def setUp(self):
        self.text = (g.ROOT / 'sources/category-ru.txt').read_text()
        self.conf = g.build(self.text)['roscomvpn.conf']
        self.rules = self.conf.split('[Rule]\n')[1].splitlines()

    def route(self, host='', address=None, country=None):
        # Small independent first-match model; NOT the Shadowrocket runtime/MMDB.
        for rule in self.rules:
            p = rule.split(',')
            if p[0] == 'DOMAIN' and host == p[1]: return p[2]
            if p[0] == 'DOMAIN-SUFFIX' and (host == p[1] or host.endswith('.' + p[1])): return p[2]
            if p[0] in ('IP-CIDR', 'IP-CIDR6') and address and ipaddress.ip_address(address) in ipaddress.ip_network(p[1]): return p[2]
            if p[0] == 'GEOIP' and country == p[1]: return p[2]
            if p[0] == 'FINAL': return p[1]
        self.fail('no final rule')

    def test_russian_domains_before_ip_fallback(self):
        for host in ['gosuslugi.ru','cdn.inappstory.ru','gpnbonus.ru','yandex.com','yadi.sk','ivi.tv','author.today','sber.world','xn--e1afmkfd.xn--p1ai']:
            with self.subTest(host=host): self.assertEqual(self.route(host, '8.8.8.8', 'US'), 'DIRECT')

    def test_foreign_and_old_exceptions(self):
        for host in ['apple.com','store.steampowered.com','microsoft.com','tiktok.com','github.com','ifconfig.me','api.ipify.org','ubs.com','windsurf.com','example.by','example.xn--90ais','example.xn--80asehdb','example.xn--80aswg','example.xn--c1avg','fake.ru.example.com']:
            with self.subTest(host=host): self.assertEqual(self.route(host, '8.8.8.8', 'US'), 'PROXY')

    def test_priorities_even_on_russian_networks(self):
        for host in ['youtube.ru', 'rr1.googlevideo.com', 't.me', 'chatgpt.com',
                     'files.oaiusercontent.com', 'api.openai.com', 'raw.githubusercontent.com',
                     'github.com', 'discord.gg', 'api.ipify.org', 'gemini.google.com']:
            with self.subTest(host=host):
                self.assertEqual(self.route(host, country='RU'), 'PROXY')
        for address in ['149.154.167.51', '2001:b28:f23d::1']:
            self.assertEqual(self.route(address=address, country='RU'), 'PROXY')
        for host in ['school.lan', 'music.yandex.ru', 'storage.mds.yandex.net',
                     'lkfl2.nalog.ru', 'push.apple.com', 'updates.cdn-apple.com',
                     'alfa-bank.com', 'vk.team', 'notyoutube.ru']:
            with self.subTest(host=host):
                self.assertEqual(self.route(host, country='US'), 'DIRECT')
        self.assertEqual(self.route('push.apple.com.example.org'), 'PROXY')

    def test_conflicts_and_shadowing(self):
        for rule in ['DOMAIN-SUFFIX,ru,DIRECT', 'DOMAIN-SUFFIX,t.me,DIRECT',
                     'GEOIP,RU,DIRECT', 'IP-CIDR,10.0.0.0/8,DIRECT']:
            with self.assertRaises(ValueError):
                g.validate(self.conf.replace('[Rule]\n', '[Rule]\n' + rule + '\n'))

    def test_upstream_cannot_override_priority(self):
        for host in ['com', 'net', '127.0.0.1']:
            with self.assertRaises(ValueError):
                g.build(self.text + '\ndomain:' + host)
        updated = g.build(self.text + '\ndomain:github.com\nfull:api.openai.com')
        self.assertEqual(updated['roscomvpn.conf'], self.conf)

    def test_same_size_replacement_fails(self):
        changed = '\n'.join('domain:sber.world' if n == 'sber.world' else f'domain:changed{i}.ru'
                            for i, (_, n) in enumerate(g.parse(self.text)))
        self.assertEqual(len(g.parse(changed)), len(g.parse(self.text)))
        def fetch(url):
            return json.dumps({'sha':'c'*40}) if 'api.github.com' in url else changed
        with self.assertRaisesRegex(ValueError, 'changed domains'):
            g.refresh(fetch=fetch)

    def test_geoip_ru_only(self):
        self.assertEqual(self.route('unknown.example', country='RU'), 'DIRECT')
        self.assertEqual(self.route('unknown.example', country='BY'), 'PROXY')

    def test_lan_ipv4_ipv6(self):
        for ip in ['192.168.1.1','10.0.0.1','172.16.0.1','100.64.0.1','127.0.0.1','169.254.1.1','::1','fd00::1','fe80::1','ff02::fb']:
            with self.subTest(ip=ip): self.assertEqual(self.route(address=ip), 'DIRECT')
        for host in ['printer.local','router.home.arpa','localhost']:
            self.assertEqual(self.route(host), 'DIRECT')

    def test_final_single_last(self):
        self.assertEqual(self.rules[-1], 'FINAL,PROXY')
        self.assertEqual(sum(r.startswith('FINAL,') for r in self.rules), 1)
        for broken in [self.conf + 'DOMAIN,a.ru,DIRECT\n', self.conf.replace('GEOIP,RU,DIRECT','FINAL,PROXY')]:
            with self.assertRaises(ValueError): g.validate(broken)

    def test_minimal_self_contained(self):
        for forbidden in ['RULE-SET,', 'DST-PORT,', 'PROCESS-NAME,', '[MITM]', '[Script]', '[Proxy]', 'GEOIP,BY']:
            self.assertNotIn(forbidden, self.conf)
        self.assertLess(sum(',DIRECT' in r for r in self.rules), 160)
        self.assertLess(len(self.rules), 600)
        self.assertEqual(self.conf.count('update-url = '), 1)
        self.assertIn(f'update-url = https://raw.githubusercontent.com/{g.REPO}/main/roscomvpn.conf', self.conf)
        self.assertIn('ipv6 = true', self.conf)
        self.assertIn('dns-direct-fallback-proxy = false', self.conf)
        self.assertIn('udp-policy-not-supported-behaviour = REJECT', self.conf)

    def test_parse_rejects_bad_sources(self):
        for text in ['', '<html>error</html>', self.text + '\nregexp:.*', self.text + '\ninclude:apple', self.text + '\nfull:bad domain', self.text + '\nkeyword:foo', self.text + '\ndomain:abc @ru']:
            with self.subTest(text=text[-35:]):
                with self.assertRaises(ValueError): g.parse(text)

    def test_idna(self):
        self.assertEqual(g.domain('рф'), 'xn--p1ai')
        for value in ['-bad.com','bad-.com','a..com','a,b.com','https://foo.com']:
            with self.assertRaises(ValueError): g.domain(value)

    def test_reproducibility(self):
        self.assertEqual(g.build(self.text), g.build(self.text))
        g.generate(check=True)

    def test_failures_preserve_all_files(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root/'sources').mkdir()
            for name in ['category-ru.txt','lock.json']:
                (root/'sources'/name).write_bytes((g.ROOT/'sources'/name).read_bytes())
            (root/'roscomvpn.conf').write_text('last good release')
            before = {p.relative_to(root): p.read_bytes() for p in root.rglob('*') if p.is_file()}
            for bad in [OSError('timeout'), '', '<html>bad</html>', self.text + '\nregexp:.*']:
                def fetch(url):
                    if isinstance(bad, Exception): raise bad
                    return json.dumps({'sha':'a'*40}) if 'api.github.com' in url else bad
                with self.assertRaises((OSError,ValueError)): g.generate(root, online=True, fetch=fetch)
                self.assertEqual(before, {p.relative_to(root): p.read_bytes() for p in root.rglob('*') if p.is_file()})

    def test_semantically_unchanged_source_no_commit_churn(self):
        def fetch(url):
            return json.dumps({'sha':'b'*40}) if 'api.github.com' in url else self.text + '\n# changed comment\n'
        self.assertEqual(g.refresh(fetch=fetch), {})

    def test_checksum_guard(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root/'sources').mkdir()
            (root/'sources/category-ru.txt').write_text(self.text)
            (root/'sources/lock.json').write_text('{"sha256":"bad"}')
            with self.assertRaises(ValueError): g.generate(root)
            self.assertFalse((root/'roscomvpn.conf').exists())

    def test_timeout_retry(self):
        with patch.object(g.urllib.request, 'urlopen', side_effect=OSError('down')) as request, patch.object(g.time, 'sleep'):
            with self.assertRaises(OSError): g.get('https://example.com')
            self.assertEqual(request.call_count, 3)
            self.assertEqual(request.call_args.kwargs['timeout'], 30)


    def test_suspicious_shrink_or_growth_fails(self):
        for changed in ['\n'.join(self.text.splitlines()[:75]), self.text + '\n' + '\n'.join(f'domain:extra{i}.ru' for i in range(100))]:
            def fetch(url):
                return json.dumps({'sha':'c'*40}) if 'api.github.com' in url else changed
            with self.assertRaises(ValueError): g.refresh(fetch=fetch)

    def test_successful_refresh_complete_and_reproducible(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            updated = self.text + '\ndomain:new-russian-service.ru\n'
            def fetch(url):
                return json.dumps({'sha':'d'*40}) if 'api.github.com' in url else updated
            g.generate(root, online=True, fetch=fetch)
            self.assertEqual((root/'sources/category-ru.txt').read_text(), updated)
            self.assertEqual(json.loads((root/'sources/lock.json').read_text())['sha256'], hashlib.sha256(updated.encode()).hexdigest())
            self.assertEqual((root/'roscomvpn.conf').read_text(), g.build(updated)['roscomvpn.conf'])
            g.generate(root, check=True)

if __name__ == '__main__': unittest.main()
