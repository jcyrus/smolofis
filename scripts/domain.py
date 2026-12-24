"""Optional custom LAN-only domain manager for SmolOfis.

Commands (root):
  plan                validate /etc/smolofis/domain.json and report required actions
  apply [--confirm]   apply Traefik routes/TLS, Compose env, Coolify URLs, and local DNS
  render-boot         idempotent boot sync called by smolofis-firstboot (no docker/systemctl)
  status              report active domain state, DNS service, certs, and origin match
  clear [--confirm]   remove custom domain config and restore default smolofis.local behavior

Without --confirm, apply and clear are dry runs and make no changes.

Files:
  /etc/smolofis/domain.json                              root-owned 0644 config
  /etc/smolofis/acme-dns.env                             root-owned 0600 DNS API credentials (acme-dns mode)
  /etc/smolofis/domain.env                               generated Compose env for Gitea & Coolify
  /etc/smolofis/dnsmasq.conf                             generated local DNS config (dns.mode == local)
  /var/lib/smolofis/coolify/proxy/dynamic/smolofis-domain.yaml
  /var/lib/smolofis/coolify/proxy/docker-compose.yml     patched in place for TLS & LAN-only middleware
  /var/lib/smolofis/coolify/proxy/acme.json              mode 0600 Let's Encrypt certificate store
"""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True

ETC = Path(os.environ.get('SMOLOFIS_ETC', '/etc/smolofis'))
DATA = Path(os.environ.get('SMOLOFIS_DATA', '/var/lib/smolofis'))
DOMAIN_CONFIG = ETC / 'domain.json'
ACME_ENV = ETC / 'acme-dns.env'
DOMAIN_ENV = ETC / 'domain.env'
DNSMASQ_CONF = ETC / 'dnsmasq.conf'
DIRECTORY_PLAN = ETC / 'directory-plan.json'
PANEL_AUTH = ETC / 'panel-auth.json'
STACK_COMPOSE = ETC / 'docker-compose.yml'

PROXY_DIR = DATA / 'coolify' / 'proxy'
PROXY_COMPOSE = PROXY_DIR / 'docker-compose.yml'
PROXY_ACME = PROXY_DIR / 'acme.json'
DYNAMIC_DIR = PROXY_DIR / 'dynamic'
DOMAIN_ROUTE = DYNAMIC_DIR / 'smolofis-domain.yaml'
WEB_CA_CRT = DATA / 'web-ca' / 'ca.crt'
WEB_CA_LEAF = PROXY_DIR / 'certs' / 'smolofis-console.crt'
DNS_UNIT = 'smolofis-dns.service'

LABEL_RE = re.compile(r'^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$')
PROVIDER_RE = re.compile(r'^[a-z0-9][a-z0-9-]{0,31}$')

PRIVATE_V4 = tuple(
    ipaddress.IPv4Network(net)
    for net in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')
)
TAILSCALE_CGNAT = ipaddress.IPv4Network('100.64.0.0/10')

TOP_KEYS = {'version', 'base_domain', 'address', 'services', 'tls', 'dns', 'lan_cidrs'}
# Optional, so configurations written before it existed stay valid.
OPTIONAL_KEYS = {'gitea_cookie_secure'}
SERVICE_KEYS = {'console', 'gitea', 'coolify'}

HTTP_CHALLENGE_FLAGS = (
    '--certificatesresolvers.letsencrypt.acme.httpchallenge=true',
    '--certificatesresolvers.letsencrypt.acme.httpchallenge.entrypoint=http',
)
LAN_MIDDLEWARE_FLAGS = (
    '--entrypoints.http.http.middlewares=smolofis-lan-only@file',
    '--entrypoints.https.http.middlewares=smolofis-lan-only@file',
)
DNS_RESOLVERS = '1.1.1.1:53,8.8.8.8:53'
MANAGED_FLAG_PREFIXES = (
    '--certificatesresolvers.letsencrypt.acme.httpchallenge=',
    '--certificatesresolvers.letsencrypt.acme.httpchallenge.entrypoint=',
    '--certificatesresolvers.letsencrypt.acme.dnschallenge=',
    '--certificatesresolvers.letsencrypt.acme.dnschallenge.provider=',
    '--certificatesresolvers.letsencrypt.acme.dnschallenge.resolvers=',
    '--entrypoints.https.http.tls.certresolver=',
    '--entrypoints.https.http.tls.domains[0].main=',
    '--entrypoints.https.http.tls.domains[0].sans=',
    '--entrypoints.http.http.middlewares=smolofis-lan-only@file',
    '--entrypoints.https.http.middlewares=smolofis-lan-only@file',
)
ACME_ENV_LINE = '/etc/smolofis/acme-dns.env'


def require(condition, message):
    if not condition:
        raise ValueError(message)


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, f'duplicate JSON field: {key}')
        result[key] = value
    return result


def read_json(path, limit=65536):
    try:
        info = path.lstat()
    except FileNotFoundError:
        raise ValueError(f'missing {path}') from None
    require(stat.S_ISREG(info.st_mode), f'{path} must be a regular file')
    require(info.st_size <= limit, f'{path} exceeds {limit} bytes')
    return json.loads(path.read_text(), object_pairs_hook=_unique_object)


def write_atomic(path, text, mode):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile('w', dir=path.parent, delete=False, encoding='utf-8') as handle:
        handle.write(text)
        temp_path = Path(handle.name)
    temp_path.chmod(mode)
    os.replace(temp_path, path)


def validate_fqdn(value, field_name):
    require(isinstance(value, str) and value == value.lower(), f'{field_name} must be a lowercase hostname')
    require(1 < len(value) <= 253, f'{field_name} length is out of range')
    require(not value.startswith('.') and not value.endswith('.') and '*' not in value,
            f'{field_name} must not contain wildcards or leading/trailing dots')
    labels = value.split('.')
    require(len(labels) >= 2 and all(LABEL_RE.fullmatch(label) for label in labels),
            f'{field_name} is not a valid domain name')
    require(not value.endswith('.local'), f'{field_name} must not end with .local (reserved for mDNS)')
    return value


def validate_private_v4(value, field_name):
    require(isinstance(value, str), f'{field_name} must be an IPv4 address string')
    try:
        ip = ipaddress.IPv4Address(value)
    except ValueError:
        raise ValueError(f'{field_name} must be a valid IPv4 address') from None
    require(any(ip in net for net in PRIVATE_V4), f'{field_name} must be a private RFC 1918 IPv4 address')
    return str(ip)


def load_directory_plan():
    if not DIRECTORY_PLAN.exists():
        return None
    raw = read_json(DIRECTORY_PLAN)
    domain = raw.get('dns_domain')
    address = raw.get('address')
    if isinstance(domain, str) and isinstance(address, str):
        return {'dns_domain': domain.lower(), 'address': str(ipaddress.IPv4Address(address))}
    return None


def validate_config(raw, directory_plan=None):
    require(isinstance(raw, dict), 'domain configuration must be a JSON object')
    extra = set(raw) - TOP_KEYS - OPTIONAL_KEYS
    require(not extra, f'unknown configuration fields: {", ".join(sorted(extra))}')
    missing = TOP_KEYS - set(raw)
    require(not missing, f'missing configuration fields: {", ".join(sorted(missing))}')
    require(type(raw['version']) is int and raw['version'] == 1, 'unsupported domain config version')

    gitea_cookie_secure = raw.get('gitea_cookie_secure', True)
    require(type(gitea_cookie_secure) is bool, 'gitea_cookie_secure must be true or false')

    base_domain = validate_fqdn(raw['base_domain'], 'base_domain')
    address = validate_private_v4(raw['address'], 'address')

    services = raw['services']
    require(isinstance(services, dict) and set(services) == SERVICE_KEYS,
            'services must define exactly console, gitea, and coolify')
    validated_services = {}
    for key in ('console', 'gitea', 'coolify'):
        host = validate_fqdn(services[key], f'services.{key}')
        is_base = host == base_domain
        suffix = f'.{base_domain}'
        is_single_child = (
            host.endswith(suffix) and '.' not in host[: -len(suffix)]
        )
        require(
            is_base or is_single_child,
            f'services.{key} must equal {base_domain} or be a single-level subdomain of it',
        )
        validated_services[key] = host
    require(len(set(validated_services.values())) == 3,
            'services.console, services.gitea, and services.coolify must be distinct hostnames')

    tls = raw['tls']
    require(isinstance(tls, dict), 'tls must be an object')
    mode = tls.get('mode')
    require(mode in ('acme-dns', 'web-ca'), 'tls.mode must be acme-dns or web-ca')
    if mode == 'acme-dns':
        require(set(tls) == {'mode', 'provider'}, 'tls must define only mode and provider for acme-dns')
        provider = tls.get('provider')
        require(isinstance(provider, str) and PROVIDER_RE.fullmatch(provider),
                'tls.provider must be a lowercase DNS provider identifier (e.g. cloudflare)')
        validated_tls = {'mode': 'acme-dns', 'provider': provider}
    else:
        require(set(tls) == {'mode'}, 'tls must not define provider when mode is web-ca')
        validated_tls = {'mode': 'web-ca'}

    dns = raw['dns']
    require(isinstance(dns, dict), 'dns must be an object')
    dns_mode = dns.get('mode')
    require(dns_mode in ('local', 'external'), 'dns.mode must be local or external')
    if dns_mode == 'local':
        require(set(dns) == {'mode', 'upstreams'}, 'dns must define only mode and upstreams for local mode')
        upstreams = dns.get('upstreams')
        require(isinstance(upstreams, list) and 1 <= len(upstreams) <= 4,
                'dns.upstreams must contain 1 to 4 IPv4 addresses')
        validated_upstreams = []
        for entry in upstreams:
            require(isinstance(entry, str), 'dns.upstreams entries must be IPv4 address strings')
            try:
                ip = ipaddress.IPv4Address(entry)
            except ValueError:
                raise ValueError(f'invalid upstream DNS address: {entry}') from None
            require(
                not ip.is_unspecified and not ip.is_multicast and not ip.is_loopback
                and not ip.is_link_local and str(ip) != address,
                f'invalid or self-referential upstream DNS address: {entry}',
            )
            validated_upstreams.append(str(ip))
        require(len(set(validated_upstreams)) == len(validated_upstreams), 'dns.upstreams must be distinct')
        validated_dns = {'mode': 'local', 'upstreams': validated_upstreams}
        if directory_plan is not None:
            require(
                address != directory_plan['address'],
                f'address {address} collides with the directory DNS address {directory_plan["address"]}; '
                'choose a separate address or set dns.mode to external',
            )
    else:
        require(set(dns) == {'mode'}, 'dns must define only mode when mode is external')
        validated_dns = {'mode': 'external'}

    cidrs = raw['lan_cidrs']
    require(isinstance(cidrs, list) and 1 <= len(cidrs) <= 8,
            'lan_cidrs must contain 1 to 8 private IPv4 CIDR blocks')
    validated_cidrs = []
    for entry in cidrs:
        require(isinstance(entry, str), 'lan_cidrs entries must be CIDR strings')
        try:
            net = ipaddress.IPv4Network(entry, strict=True)
        except ValueError:
            raise ValueError(f'invalid strict IPv4 CIDR: {entry}') from None
        require(not net.overlaps(TAILSCALE_CGNAT), f'lan_cidrs must not include Tailscale range: {entry}')
        require(any(net.subnet_of(priv) for priv in PRIVATE_V4),
                f'lan_cidrs must be within RFC 1918 private ranges: {entry}')
        validated_cidrs.append(str(net))

    return {
        'version': 1,
        'base_domain': base_domain,
        'address': address,
        'services': validated_services,
        'tls': validated_tls,
        'dns': validated_dns,
        'lan_cidrs': validated_cidrs,
        'gitea_cookie_secure': gitea_cookie_secure,
    }


def check_acme_env(path=None):
    target = path or ACME_ENV
    try:
        info = target.lstat()
    except FileNotFoundError:
        raise ValueError(f'missing {target} (required for acme-dns mode, root-owned mode 0600)') from None
    require(stat.S_ISREG(info.st_mode), f'{target} must be a regular file (not a symlink)')
    require(info.st_nlink == 1, f'{target} must not have multiple hard links')
    require(info.st_uid == 0, f'{target} must be owned by root')
    require(stat.S_IMODE(info.st_mode) == 0o600, f'{target} must have mode 0600')
    require(info.st_size > 0, f'{target} must not be empty')
    content = target.read_text(encoding='utf-8')
    has_kv = any(
        line.strip() and not line.strip().startswith('#') and '=' in line
        for line in content.splitlines()
    )
    require(has_kv, f'{target} must contain at least one KEY=VALUE credential line')


def render_traefik_dynamic(cfg):
    console_host = cfg['services']['console']
    gitea_host = cfg['services']['gitea']
    coolify_host = cfg['services']['coolify']
    base_domain = cfg['base_domain']
    source_ranges = list(cfg['lan_cidrs']) + ['127.0.0.1/32', '::1/128', '172.16.0.0/12']
    range_lines = '\n'.join(f'          - {cidr}' for cidr in source_ranges)

    router_tls = '      tls: {}\n'
    console_tls = router_tls
    if cfg['tls']['mode'] == 'acme-dns':
        # Exactly one router asks for the wildcard: several asking at once race
        # on the same DNS-01 record. Traefik then picks it by server name for
        # every other router. The default store is left to web_ca.py, whose
        # certificate must answer https://<LAN address> (sent without a server
        # name). If both files defined it, Traefik would skip this one and
        # never request the wildcard.
        console_tls = (
            '      tls:\n'
            '        certResolver: letsencrypt\n'
            '        domains:\n'
            f'          - main: {base_domain}\n'
            '            sans:\n'
            f'              - "*.{base_domain}"\n'
        )

    trust_router = ''
    if cfg['tls']['mode'] == 'web-ca':
        trust_router = (
            '    smolofis-domain-trust-http:\n'
            '      entryPoints:\n'
            '        - http\n'
            f'      rule: Host(`{console_host}`) && PathPrefix(`/trust`)\n'
            '      priority: 20\n'
            '      service: smolofis-panel\n'
        )

    return (
        '# Generated by smolofis-admin domain. Do not edit by hand.\n'
        'http:\n'
        '  middlewares:\n'
        '    smolofis-lan-only:\n'
        '      ipAllowList:\n'
        '        sourceRange:\n'
        f'{range_lines}\n'
        '    smolofis-domain-https:\n'
        '      redirectScheme:\n'
        '        scheme: https\n'
        '        permanent: false\n'
        '  routers:\n'
        '    smolofis-domain-console:\n'
        '      entryPoints:\n'
        '        - https\n'
        f'      rule: Host(`{console_host}`)\n'
        '      priority: 10\n'
        '      service: smolofis-domain-console\n'
        f'{console_tls}'
        '    smolofis-domain-console-http:\n'
        '      entryPoints:\n'
        '        - http\n'
        f'      rule: Host(`{console_host}`)\n'
        '      priority: 10\n'
        '      middlewares:\n'
        '        - smolofis-domain-https\n'
        '      service: smolofis-domain-console\n'
        f'{trust_router}'
        '    smolofis-domain-gitea:\n'
        '      entryPoints:\n'
        '        - https\n'
        f'      rule: Host(`{gitea_host}`)\n'
        '      priority: 10\n'
        '      service: smolofis-domain-gitea\n'
        f'{router_tls}'
        '    smolofis-domain-gitea-http:\n'
        '      entryPoints:\n'
        '        - http\n'
        f'      rule: Host(`{gitea_host}`)\n'
        '      priority: 10\n'
        '      middlewares:\n'
        '        - smolofis-domain-https\n'
        '      service: smolofis-domain-gitea\n'
        '    smolofis-domain-coolify-ws:\n'
        '      entryPoints:\n'
        '        - https\n'
        f'      rule: Host(`{coolify_host}`) && PathPrefix(`/app`)\n'
        '      priority: 20\n'
        '      service: smolofis-domain-coolify-ws\n'
        f'{router_tls}'
        '    smolofis-domain-coolify-terminal:\n'
        '      entryPoints:\n'
        '        - https\n'
        f'      rule: Host(`{coolify_host}`) && PathPrefix(`/terminal/ws`)\n'
        '      priority: 20\n'
        '      service: smolofis-domain-coolify-terminal\n'
        f'{router_tls}'
        '    smolofis-domain-coolify:\n'
        '      entryPoints:\n'
        '        - https\n'
        f'      rule: Host(`{coolify_host}`)\n'
        '      priority: 10\n'
        '      service: smolofis-domain-coolify\n'
        f'{router_tls}'
        '    smolofis-domain-coolify-http:\n'
        '      entryPoints:\n'
        '        - http\n'
        f'      rule: Host(`{coolify_host}`)\n'
        '      priority: 10\n'
        '      middlewares:\n'
        '        - smolofis-domain-https\n'
        '      service: smolofis-domain-coolify\n'
        '  services:\n'
        '    smolofis-domain-console:\n'
        '      loadBalancer:\n'
        '        servers:\n'
        '          - url: http://host.docker.internal:8091\n'
        '    smolofis-domain-gitea:\n'
        '      loadBalancer:\n'
        '        servers:\n'
        '          - url: http://host.docker.internal:3000\n'
        '    smolofis-domain-coolify-ws:\n'
        '      loadBalancer:\n'
        '        servers:\n'
        '          - url: http://host.docker.internal:6001\n'
        '    smolofis-domain-coolify-terminal:\n'
        '      loadBalancer:\n'
        '        servers:\n'
        '          - url: http://host.docker.internal:6002\n'
        '    smolofis-domain-coolify:\n'
        '      loadBalancer:\n'
        '        servers:\n'
        '          - url: http://host.docker.internal:8000\n'
    )


def render_domain_env(cfg):
    gitea_host = cfg['services']['gitea']
    coolify_host = cfg['services']['coolify']
    cookie_secure = 'true' if cfg['gitea_cookie_secure'] else 'false'
    return (
        '# Generated by smolofis-admin domain. Do not edit by hand.\n'
        f'SMOLOFIS_GITEA_DOMAIN={gitea_host}\n'
        f'SMOLOFIS_GITEA_ROOT_URL=https://{gitea_host}/\n'
        f'SMOLOFIS_GITEA_SSH_DOMAIN={gitea_host}\n'
        f'SMOLOFIS_GITEA_COOKIE_SECURE={cookie_secure}\n'
        f'SMOLOFIS_COOLIFY_URL=https://{coolify_host}\n'
    )


def render_dnsmasq_conf(cfg, directory_plan=None):
    base = cfg['base_domain']
    addr = cfg['address']
    lines = [
        '# Generated by smolofis-admin domain. Do not edit by hand.',
        'no-resolv',
        'no-hosts',
        'bind-interfaces',
        f'listen-address={addr}',
        'domain-needed',
        'bogus-priv',
        f'address=/{base}/{addr}',
        'address=/use-application-dns.net/',
    ]
    if directory_plan is not None:
        lines.append(f'server=/{directory_plan["dns_domain"]}/{directory_plan["address"]}')
    for upstream in cfg['dns']['upstreams']:
        lines.append(f'server={upstream}')
    lines.append('cache-size=1000')
    return '\n'.join(lines) + '\n'


def _find_traefik_command_block(lines):
    """Return (start_idx, end_idx, item_indent) for traefik service command list."""
    in_traefik = False
    traefik_indent = -1
    for i, line in enumerate(lines):
        stripped = line.strip()
        if not stripped or stripped.startswith('#'):
            continue
        indent = len(line) - len(line.lstrip(' '))
        if stripped == 'traefik:' and not in_traefik:
            in_traefik = True
            traefik_indent = indent
            continue
        if in_traefik and indent <= traefik_indent:
            break
        if in_traefik and stripped == 'command:':
            cmd_indent = indent
            item_indent = ' ' * (cmd_indent + 2)
            j = i + 1
            while j < len(lines):
                s = lines[j].strip()
                if not s or s.startswith('#'):
                    j += 1
                    continue
                cur_indent = len(lines[j]) - len(lines[j].lstrip(' '))
                if cur_indent <= cmd_indent:
                    break
                if s.startswith('- '):
                    item_indent = ' ' * cur_indent
                j += 1
            return i, j, item_indent
    raise ValueError('could not locate traefik command list in proxy docker-compose.yml')


def _update_env_file(lines, include_acme_env):
    """Add or remove /etc/smolofis/acme-dns.env under the traefik service env_file."""
    in_traefik = False
    traefik_indent = -1
    traefik_idx = -1
    env_idx = -1
    env_indent = -1
    env_end = -1
    item_indent = ''
    for i, line in enumerate(lines):
        stripped = line.strip()
        if not stripped or stripped.startswith('#'):
            continue
        indent = len(line) - len(line.lstrip(' '))
        if stripped == 'traefik:' and not in_traefik:
            in_traefik = True
            traefik_indent = indent
            traefik_idx = i
            continue
        if in_traefik and indent <= traefik_indent:
            break
        if in_traefik and stripped == 'env_file:':
            env_idx = i
            env_indent = indent
            item_indent = ' ' * (env_indent + 2)
            j = i + 1
            while j < len(lines):
                s = lines[j].strip()
                if not s or s.startswith('#'):
                    j += 1
                    continue
                cur = len(lines[j]) - len(lines[j].lstrip(' '))
                if cur <= env_indent:
                    break
                if s.startswith('- '):
                    item_indent = ' ' * cur
                j += 1
            env_end = j
            break

    require(traefik_idx >= 0, 'could not locate traefik service in proxy docker-compose.yml')
    result = list(lines)

    if include_acme_env:
        if env_idx >= 0:
            entries = result[env_idx + 1:env_end]
            if any(line.strip().lstrip('- ').strip().strip('"\'') == ACME_ENV_LINE for line in entries):
                return result
            result.insert(env_end, f'{item_indent}- {ACME_ENV_LINE}\n')
        else:
            key_indent = ' ' * (traefik_indent + 2)
            val_indent = ' ' * (traefik_indent + 4)
            # Insert right after traefik: header line.
            result.insert(traefik_idx + 1, f'{key_indent}env_file:\n')
            result.insert(traefik_idx + 2, f'{val_indent}- {ACME_ENV_LINE}\n')
    else:
        if env_idx >= 0:
            kept = [
                line for line in result[env_idx + 1:env_end]
                if line.strip().lstrip('- ').strip().strip('"\'') != ACME_ENV_LINE
            ]
            has_items = any(line.strip().startswith('- ') for line in kept)
            if has_items:
                result[env_idx + 1:env_end] = kept
            else:
                result[env_idx:env_end] = []
    return result


def patch_proxy_compose(text, cfg):
    """Return updated coolify/proxy/docker-compose.yml text. Pass cfg=None to clear."""
    lines = text.splitlines(keepends=True)
    if lines and not lines[-1].endswith('\n'):
        lines[-1] += '\n'

    acme_dns = cfg is not None and cfg['tls']['mode'] == 'acme-dns'
    lines = _update_env_file(lines, include_acme_env=acme_dns)
    cmd_idx, cmd_end, item_indent = _find_traefik_command_block(lines)

    preserved = []
    for line in lines[cmd_idx + 1:cmd_end]:
        stripped = line.strip()
        if stripped.startswith('- '):
            flag = stripped[2:].strip().strip('"\'')
            if any(flag.startswith(prefix) for prefix in MANAGED_FLAG_PREFIXES):
                continue
        preserved.append(line)

    new_flags = []
    if acme_dns:
        base = cfg['base_domain']
        provider = cfg['tls']['provider']
        new_flags.extend([
            '--certificatesresolvers.letsencrypt.acme.dnschallenge=true',
            f'--certificatesresolvers.letsencrypt.acme.dnschallenge.provider={provider}',
            f'--certificatesresolvers.letsencrypt.acme.dnschallenge.resolvers={DNS_RESOLVERS}',
            '--entrypoints.https.http.tls.certresolver=letsencrypt',
            f'--entrypoints.https.http.tls.domains[0].main={base}',
            f'--entrypoints.https.http.tls.domains[0].sans=*.{base}',
        ])
    else:
        new_flags.extend(HTTP_CHALLENGE_FLAGS)

    if cfg is not None:
        new_flags.extend(LAN_MIDDLEWARE_FLAGS)

    # Remove trailing blank lines inside block before appending managed flags.
    while preserved and not preserved[-1].strip():
        preserved.pop()
    for flag in new_flags:
        preserved.append(f'{item_indent}- {flag}\n')

    lines[cmd_idx + 1:cmd_end] = preserved
    return ''.join(lines)


def ensure_acme_json():
    PROXY_DIR.mkdir(parents=True, exist_ok=True)
    if not PROXY_ACME.exists():
        fd = os.open(PROXY_ACME, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        os.close(fd)
    else:
        PROXY_ACME.chmod(0o600)


def panel_origins_include(console_host):
    if not PANEL_AUTH.exists():
        return {'present': False, 'matches': False}
    try:
        data = read_json(PANEL_AUTH)
        origins = data.get('origins') or ([data['origin']] if 'origin' in data else [])
        expected = f'https://{console_host}'
        return {'present': True, 'matches': expected in origins, 'expected': expected}
    except (ValueError, KeyError, TypeError):
        return {'present': True, 'matches': False}


def query_coolify_apps():
    if os.environ.get('SMOLOFIS_SKIP_RUNTIME') == '1':
        return []
    php = (
        '$out = [];'
        'foreach (App\\Models\\Application::all() as $a) {'
        '  if ($a->fqdn) $out[] = ["kind" => "application", "name" => $a->name, "fqdn" => $a->fqdn];'
        '}'
        'foreach (App\\Models\\ServiceApplication::all() as $s) {'
        '  if ($s->fqdn) $out[] = ["kind" => "service", "name" => $s->name, "fqdn" => $s->fqdn];'
        '}'
        'echo json_encode($out);'
    )
    try:
        running = subprocess.run(
            ['docker', 'inspect', '-f', '{{.State.Running}}', 'smolofis-coolify'],
            capture_output=True, text=True, timeout=10,
        )
        if running.returncode != 0 or running.stdout.strip() != 'true':
            return []
        result = subprocess.run(
            ['docker', 'exec', 'smolofis-coolify', 'php', 'artisan', 'tinker', f'--execute={php}'],
            capture_output=True, text=True, timeout=20,
        )
        if result.returncode != 0:
            return []
        for line in reversed(result.stdout.splitlines()):
            line = line.strip()
            if line.startswith('['):
                return json.loads(line)
    except (OSError, subprocess.SubprocessError, ValueError):
        return []
    return []


def run_cmd(args, env=None, timeout=120):
    result = subprocess.run(args, capture_output=True, text=True, env=env, timeout=timeout)
    require(
        result.returncode == 0,
        f'command failed ({args[0]}): {(result.stderr or result.stdout).strip()[-400:]}',
    )
    return result.stdout


def load_env_file(path):
    env = os.environ.copy()
    if path.exists():
        for raw in path.read_text(encoding='utf-8').splitlines():
            line = raw.strip()
            if not line or line.startswith('#') or '=' not in line:
                continue
            key, val = line.split('=', 1)
            env[key.strip()] = val.strip()
    return env


def dns_unit_active():
    if os.environ.get('SMOLOFIS_SKIP_RUNTIME') == '1':
        return False
    try:
        res = subprocess.run(['systemctl', 'is-active', '--quiet', DNS_UNIT], timeout=10)
        return res.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def cmd_plan():
    directory_plan = load_directory_plan()
    cfg = validate_config(read_json(DOMAIN_CONFIG), directory_plan=directory_plan)
    warnings = []
    if cfg['tls']['mode'] == 'acme-dns':
        check_acme_env()
    else:
        if not WEB_CA_CRT.exists():
            warnings.append('web-ca is not initialized yet; run sudo smolofis-admin web-ca init after apply')

    if not cfg['gitea_cookie_secure']:
        warnings.append('gitea_cookie_secure is false: Gitea sign-in works over plain HTTP by address, so sessions '
                        'cross the LAN unencrypted; remove it once your LAN DNS resolves the domain')

    apps = query_coolify_apps()
    sslip_apps = [app for app in apps if '.sslip.io' in (app.get('fqdn') or '')]
    reserved = set(cfg['services'].values())
    collisions = [
        app for app in apps
        if any(
            part.strip().removeprefix('https://').removeprefix('http://').split('/')[0].split(':')[0] in reserved
            for part in (app.get('fqdn') or '').split(',')
        )
    ]

    auth_check = panel_origins_include(cfg['services']['console'])
    next_steps = []
    if not auth_check.get('matches'):
        next_steps.append(
            f'add https://{cfg["services"]["console"]} to origins in {PANEL_AUTH} and run sudo smolofis-admin console-enroll <admin>'
        )
    if cfg['dns']['mode'] == 'local':
        next_steps.append(
            f'configure your router conditional forwarder for {cfg["base_domain"]} -> {cfg["address"]}:53 (or DHCP DNS {cfg["address"]})'
        )
    else:
        next_steps.append(
            f'create DNS records for {cfg["base_domain"]} and *.{cfg["base_domain"]} -> {cfg["address"]} in your external LAN DNS'
        )
    if sslip_apps:
        next_steps.append('update existing *.sslip.io apps in Coolify UI to https://<app>.' + cfg['base_domain'] + ' and redeploy')

    return {
        'valid': True,
        'config': cfg,
        'directory_plan': directory_plan,
        'panel_auth': auth_check,
        'existing_apps': apps,
        'sslip_apps': sslip_apps,
        'collisions': collisions,
        'warnings': warnings,
        'next_steps': next_steps,
    }


def _reconcile_coolify_db(cfg):
    wildcard = f'https://{cfg["base_domain"]}'
    fqdn = f'https://{cfg["services"]["coolify"]}'
    php = (
        '$settings = App\\Models\\Server::find(0)->settings;'
        f'$settings->wildcard_domain = {json.dumps(wildcard)};'
        '$settings->save();'
        'App\\Models\\InstanceSettings::updateOrCreate(["id" => 0], ["fqdn" => ' + json.dumps(fqdn) + ']);'
    )
    run_cmd(['docker', 'exec', 'smolofis-coolify', 'php', 'artisan', 'tinker', f'--execute={php}'], timeout=30)


def cmd_apply(confirm):
    plan = cmd_plan()
    if not confirm:
        return {'applied': False, 'dry_run': True, 'plan': plan}
    require(not plan['collisions'], 'an existing Coolify app uses one of the reserved console/gitea/coolify hostnames')
    cfg = plan['config']
    directory_plan = plan['directory_plan']

    # Write dynamic middleware/routes FIRST so entrypoint references never dangle.
    write_atomic(DOMAIN_ROUTE, render_traefik_dynamic(cfg), 0o644)
    if cfg['tls']['mode'] == 'acme-dns':
        ensure_acme_json()

    if PROXY_COMPOSE.exists():
        patched = patch_proxy_compose(PROXY_COMPOSE.read_text(encoding='utf-8'), cfg)
        write_atomic(PROXY_COMPOSE, patched, 0o644)

    write_atomic(DOMAIN_ENV, render_domain_env(cfg), 0o644)

    if cfg['dns']['mode'] == 'local':
        write_atomic(DNSMASQ_CONF, render_dnsmasq_conf(cfg, directory_plan=directory_plan), 0o644)
    elif DNSMASQ_CONF.exists():
        DNSMASQ_CONF.unlink()

    if os.environ.get('SMOLOFIS_SKIP_RUNTIME') != '1':
        if PROXY_COMPOSE.exists():
            run_cmd([
                'docker', 'compose', '--project-name', 'coolify-proxy',
                '--file', str(PROXY_COMPOSE), 'up', '-d', '--force-recreate',
            ])
        if STACK_COMPOSE.exists():
            stack_env = load_env_file(DOMAIN_ENV)
            run_cmd([
                'docker', 'compose', '--project-name', 'smolofis',
                '--file', str(STACK_COMPOSE), 'up', '-d', 'gitea', 'coolify',
            ], env=stack_env)
        try:
            _reconcile_coolify_db(cfg)
        except (ValueError, OSError, subprocess.SubprocessError) as err:
            plan['warnings'].append(f'could not update Coolify DB settings: {err}')
        if cfg['dns']['mode'] == 'local':
            run_cmd(['systemctl', 'restart', DNS_UNIT], timeout=30)
        else:
            subprocess.run(['systemctl', 'stop', DNS_UNIT], capture_output=True, timeout=30)

    return {'applied': True, 'config': cfg, 'warnings': plan['warnings'], 'next_steps': plan['next_steps']}


def cmd_render_boot():
    if not DOMAIN_CONFIG.exists():
        for path in (DOMAIN_ROUTE, DOMAIN_ENV, DNSMASQ_CONF):
            if path.exists():
                path.unlink()
        return {'configured': False}

    directory_plan = load_directory_plan()
    cfg = validate_config(read_json(DOMAIN_CONFIG), directory_plan=directory_plan)
    write_atomic(DOMAIN_ROUTE, render_traefik_dynamic(cfg), 0o644)
    if cfg['tls']['mode'] == 'acme-dns':
        ensure_acme_json()
    if PROXY_COMPOSE.exists():
        patched = patch_proxy_compose(PROXY_COMPOSE.read_text(encoding='utf-8'), cfg)
        write_atomic(PROXY_COMPOSE, patched, 0o644)
    write_atomic(DOMAIN_ENV, render_domain_env(cfg), 0o644)
    if cfg['dns']['mode'] == 'local':
        write_atomic(DNSMASQ_CONF, render_dnsmasq_conf(cfg, directory_plan=directory_plan), 0o644)
    elif DNSMASQ_CONF.exists():
        DNSMASQ_CONF.unlink()
    return {'configured': True, 'base_domain': cfg['base_domain']}


def cmd_status():
    if not DOMAIN_CONFIG.exists():
        return {
            'configured': False,
            'route_installed': DOMAIN_ROUTE.exists(),
            'dns_service_active': dns_unit_active(),
        }
    directory_plan = load_directory_plan()
    cfg = validate_config(read_json(DOMAIN_CONFIG), directory_plan=directory_plan)
    acme_size = PROXY_ACME.stat().st_size if PROXY_ACME.exists() else 0
    return {
        'configured': True,
        'base_domain': cfg['base_domain'],
        'address': cfg['address'],
        'services': cfg['services'],
        'tls_mode': cfg['tls']['mode'],
        'dns_mode': cfg['dns']['mode'],
        'route_installed': DOMAIN_ROUTE.exists(),
        'env_installed': DOMAIN_ENV.exists(),
        'dnsmasq_installed': DNSMASQ_CONF.exists(),
        'dns_service_active': dns_unit_active(),
        'acme_json_present': PROXY_ACME.exists(),
        'acme_json_bytes': acme_size,
        'web_ca_certificate': WEB_CA_LEAF.exists(),
        'panel_auth': panel_origins_include(cfg['services']['console']),
    }


def cmd_clear(confirm):
    report = {
        'cleared': False,
        'will_remove': [str(p) for p in (DOMAIN_CONFIG, DOMAIN_ROUTE, DOMAIN_ENV, DNSMASQ_CONF) if p.exists()],
        'preserved': [str(ACME_ENV)] if ACME_ENV.exists() else [],
    }
    if not confirm:
        report['dry_run'] = True
        return report

    # Restore proxy compose BEFORE removing smolofis-domain.yaml so middleware never dangles.
    if PROXY_COMPOSE.exists():
        restored = patch_proxy_compose(PROXY_COMPOSE.read_text(encoding='utf-8'), None)
        write_atomic(PROXY_COMPOSE, restored, 0o644)

    for path in (DOMAIN_CONFIG, DOMAIN_ROUTE, DOMAIN_ENV, DNSMASQ_CONF):
        if path.exists():
            path.unlink()

    if os.environ.get('SMOLOFIS_SKIP_RUNTIME') != '1':
        subprocess.run(['systemctl', 'stop', DNS_UNIT], capture_output=True, timeout=30)
        if PROXY_COMPOSE.exists():
            run_cmd([
                'docker', 'compose', '--project-name', 'coolify-proxy',
                '--file', str(PROXY_COMPOSE), 'up', '-d', '--force-recreate',
            ])
        if STACK_COMPOSE.exists():
            run_cmd([
                'docker', 'compose', '--project-name', 'smolofis',
                '--file', str(STACK_COMPOSE), 'up', '-d', 'gitea', 'coolify',
            ])

    report['cleared'] = True
    return report


def main(argv):
    parser = argparse.ArgumentParser(prog='smolofis-admin domain')
    parser.add_argument('command', choices=['plan', 'apply', 'render-boot', 'status', 'clear'])
    parser.add_argument('--confirm', action='store_true')
    args = parser.parse_args(argv)
    try:
        if args.confirm and args.command not in ('apply', 'clear'):
            raise ValueError('--confirm is only valid with apply or clear')
        if args.command == 'plan':
            result = cmd_plan()
        elif args.command == 'apply':
            result = cmd_apply(args.confirm)
        elif args.command == 'render-boot':
            result = cmd_render_boot()
        elif args.command == 'status':
            result = cmd_status()
        else:
            result = cmd_clear(args.confirm)
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        print(f'domain: {error}', file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
