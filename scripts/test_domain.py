import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest

SCRIPT = Path(__file__).with_name('domain.py')

PROXY_COMPOSE_SAMPLE = """name: coolify-proxy
networks:
  coolify:
    external: true
services:
  traefik:
    container_name: coolify-proxy
    image: traefik:v3.7.16
    restart: unless-stopped
    command:
      - --ping=true
      - --providers.file.directory=/traefik/dynamic/
      - --certificatesresolvers.letsencrypt.acme.httpchallenge=true
      - --certificatesresolvers.letsencrypt.acme.httpchallenge.entrypoint=http
      - --certificatesresolvers.letsencrypt.acme.storage=/traefik/acme.json
      - --providers.docker=true
"""


def load_module(etc_dir, data_dir):
    os.environ['SMOLOFIS_ETC'] = str(etc_dir)
    os.environ['SMOLOFIS_DATA'] = str(data_dir)
    os.environ['SMOLOFIS_SKIP_RUNTIME'] = '1'
    spec = importlib.util.spec_from_file_location('smolofis_domain_test', SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def sample_config(**overrides):
    cfg = {
        'version': 1,
        'base_domain': 'office.example.com',
        'address': '192.168.10.20',
        'services': {
            'console': 'office.example.com',
            'gitea': 'git.office.example.com',
            'coolify': 'coolify.office.example.com',
        },
        'tls': {'mode': 'acme-dns', 'provider': 'cloudflare'},
        'dns': {'mode': 'local', 'upstreams': ['1.1.1.1', '8.8.8.8']},
        'lan_cidrs': ['192.168.10.0/24'],
    }
    cfg.update(overrides)
    return cfg


class DomainHelperTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.etc = Path(self.tmp.name) / 'etc'
        self.data = Path(self.tmp.name) / 'data'
        self.etc.mkdir()
        (self.data / 'coolify' / 'proxy' / 'dynamic').mkdir(parents=True)
        self.domain = load_module(self.etc, self.data)

    def tearDown(self):
        self.tmp.cleanup()

    def test_validate_accepts_valid_config_and_rejects_bad_inputs(self):
        valid = self.domain.validate_config(sample_config())
        self.assertEqual(valid['base_domain'], 'office.example.com')

        cases = [
            sample_config(version=2),
            sample_config(base_domain='office.local'),
            sample_config(base_domain='*.office.example.com'),
            sample_config(base_domain='Office.Example.com'),
            sample_config(address='203.0.113.10'),
            sample_config(lan_cidrs=['0.0.0.0/0']),
            sample_config(lan_cidrs=['100.64.0.0/10']),
            sample_config(lan_cidrs=['192.168.10.5/24']),
            sample_config(services={
                'console': 'office.example.com',
                'gitea': 'deep.git.office.example.com',
                'coolify': 'coolify.office.example.com',
            }),
            sample_config(services={
                'console': 'office.example.com',
                'gitea': 'office.example.com',
                'coolify': 'coolify.office.example.com',
            }),
            sample_config(tls={'mode': 'web-ca', 'provider': 'cloudflare'}),
            sample_config(tls={'mode': 'acme-dns', 'provider': 'BAD PROVIDER'}),
            sample_config(dns={'mode': 'local', 'upstreams': ['192.168.10.20']}),
            sample_config(dns={'mode': 'external', 'upstreams': ['1.1.1.1']}),
            sample_config(gitea_cookie_secure='false'),
            sample_config(gitea_cookie_secure=0),
            sample_config(gitea_cookies=False),
        ]
        for bad in cases:
            with self.assertRaises(ValueError, msg=str(bad)):
                self.domain.validate_config(bad)

        ad = {'dns_domain': 'office.smolofis.test', 'address': '192.168.10.20'}
        with self.assertRaises(ValueError):
            self.domain.validate_config(sample_config(), directory_plan=ad)

    def test_traefik_dynamic_rendering_for_acme_and_web_ca(self):
        acme_cfg = self.domain.validate_config(sample_config())
        acme_yaml = self.domain.render_traefik_dynamic(acme_cfg)
        self.assertIn('smolofis-lan-only:', acme_yaml)
        self.assertIn('- 192.168.10.0/24', acme_yaml)
        self.assertIn('Host(`office.example.com`)', acme_yaml)
        self.assertIn('Host(`git.office.example.com`)', acme_yaml)
        self.assertIn('Host(`coolify.office.example.com`) && PathPrefix(`/app`)', acme_yaml)
        self.assertIn('Host(`coolify.office.example.com`) && PathPrefix(`/terminal/ws`)', acme_yaml)
        # One requester avoids the DNS-01 race, and the default store stays free
        # for the web CA certificate that answers https://<LAN address>.
        self.assertEqual(acme_yaml.count('certResolver: letsencrypt'), 1)
        console = acme_yaml.split('    smolofis-domain-console:\n')[1].split('    smolofis-domain-console-http:\n')[0]
        self.assertIn('certResolver: letsencrypt', console)
        self.assertNotIn('stores:', acme_yaml)
        self.assertIn('main: office.example.com', acme_yaml)
        self.assertIn('- "*.office.example.com"', acme_yaml)
        self.assertIn('tls: {}', acme_yaml)
        self.assertNotIn('smolofis-domain-trust-http:', acme_yaml)

        web_ca_cfg = self.domain.validate_config(sample_config(tls={'mode': 'web-ca'}))
        web_ca_yaml = self.domain.render_traefik_dynamic(web_ca_cfg)
        self.assertIn('smolofis-domain-trust-http:', web_ca_yaml)
        self.assertIn('PathPrefix(`/trust`)', web_ca_yaml)
        self.assertIn('tls: {}', web_ca_yaml)
        self.assertNotIn('certResolver:', web_ca_yaml)
        self.assertNotIn('stores:', web_ca_yaml)

    def test_gitea_cookies_are_secure_unless_opted_out(self):
        default = self.domain.validate_config(sample_config())
        self.assertIn('SMOLOFIS_GITEA_COOKIE_SECURE=true\n', self.domain.render_domain_env(default))
        opted_out = self.domain.validate_config(sample_config(gitea_cookie_secure=False))
        self.assertIn('SMOLOFIS_GITEA_COOKIE_SECURE=false\n', self.domain.render_domain_env(opted_out))

    def test_dnsmasq_rendering_with_and_without_directory(self):
        cfg = self.domain.validate_config(sample_config())
        without_ad = self.domain.render_dnsmasq_conf(cfg)
        self.assertIn('listen-address=192.168.10.20', without_ad)
        self.assertIn('address=/office.example.com/192.168.10.20', without_ad)
        self.assertIn('address=/use-application-dns.net/', without_ad)
        self.assertIn('server=1.1.1.1', without_ad)
        self.assertNotIn('office.smolofis.test', without_ad)

        ad = {'dns_domain': 'office.smolofis.test', 'address': '192.168.10.254'}
        with_ad = self.domain.render_dnsmasq_conf(cfg, directory_plan=ad)
        self.assertIn('server=/office.smolofis.test/192.168.10.254', with_ad)

    def test_proxy_compose_patch_idempotent_and_revertible(self):
        acme_cfg = self.domain.validate_config(sample_config())
        patched = self.domain.patch_proxy_compose(PROXY_COMPOSE_SAMPLE, acme_cfg)
        self.assertIn('/etc/smolofis/acme-dns.env', patched)
        self.assertIn('--certificatesresolvers.letsencrypt.acme.dnschallenge=true', patched)
        self.assertIn('--certificatesresolvers.letsencrypt.acme.dnschallenge.provider=cloudflare', patched)
        self.assertIn('--certificatesresolvers.letsencrypt.acme.dnschallenge.resolvers=1.1.1.1:53,8.8.8.8:53', patched)
        self.assertIn('--entrypoints.https.http.tls.domains[0].main=office.example.com', patched)
        self.assertIn('--entrypoints.https.http.tls.domains[0].sans=*.office.example.com', patched)
        self.assertIn('--entrypoints.http.http.middlewares=smolofis-lan-only@file', patched)
        self.assertIn('--entrypoints.https.http.middlewares=smolofis-lan-only@file', patched)
        self.assertNotIn('httpchallenge', patched)

        # Idempotency
        self.assertEqual(patched, self.domain.patch_proxy_compose(patched, acme_cfg))

        # Switch to web-ca removes DNS-01 and env_file, keeps LAN-only middleware
        web_ca_cfg = self.domain.validate_config(sample_config(tls={'mode': 'web-ca'}))
        web_ca_patched = self.domain.patch_proxy_compose(patched, web_ca_cfg)
        self.assertNotIn('acme-dns.env', web_ca_patched)
        self.assertNotIn('dnschallenge', web_ca_patched)
        self.assertIn('--certificatesresolvers.letsencrypt.acme.httpchallenge=true', web_ca_patched)
        self.assertIn('--entrypoints.https.http.middlewares=smolofis-lan-only@file', web_ca_patched)

        # Clear restores HTTP-01 and removes LAN-only middleware and env_file
        cleared = self.domain.patch_proxy_compose(patched, None)
        self.assertNotIn('acme-dns.env', cleared)
        self.assertNotIn('smolofis-lan-only@file', cleared)
        self.assertNotIn('dnschallenge', cleared)
        self.assertIn('--certificatesresolvers.letsencrypt.acme.httpchallenge=true', cleared)

    def test_acme_env_mode_check(self):
        env_file = self.etc / 'acme-dns.env'
        env_file.write_text('CF_DNS_API_TOKEN=example-token\n')
        env_file.chmod(0o644)
        with self.assertRaises(ValueError):
            self.domain.check_acme_env(env_file)
        env_file.chmod(0o600)
        # Skip uid==0 failure when running unit tests as a non-root developer.
        if os.geteuid() == 0:
            self.domain.check_acme_env(env_file)

    def test_render_boot_and_clear_round_trip(self):
        (self.etc / 'domain.json').write_text(json.dumps(sample_config()))
        proxy_compose = self.data / 'coolify' / 'proxy' / 'docker-compose.yml'
        proxy_compose.write_text(PROXY_COMPOSE_SAMPLE)

        res = self.domain.cmd_render_boot()
        self.assertTrue(res['configured'])
        self.assertTrue((self.data / 'coolify' / 'proxy' / 'dynamic' / 'smolofis-domain.yaml').exists())
        self.assertTrue((self.etc / 'domain.env').exists())
        self.assertTrue((self.etc / 'dnsmasq.conf').exists())
        self.assertTrue((self.data / 'coolify' / 'proxy' / 'acme.json').exists())

        dry = self.domain.cmd_clear(confirm=False)
        self.assertTrue(dry['dry_run'])
        self.assertTrue((self.etc / 'domain.json').exists())

        done = self.domain.cmd_clear(confirm=True)
        self.assertTrue(done['cleared'])
        self.assertFalse((self.etc / 'domain.json').exists())
        self.assertFalse((self.etc / 'domain.env').exists())
        self.assertFalse((self.etc / 'dnsmasq.conf').exists())
        self.assertFalse((self.data / 'coolify' / 'proxy' / 'dynamic' / 'smolofis-domain.yaml').exists())
        self.assertNotIn('smolofis-lan-only@file', proxy_compose.read_text())


if __name__ == '__main__':
    unittest.main()
