"""Device web CA: trusted HTTPS for the console on the office network.

Commands (root):
  init     create the CA once (ECDSA P-256, 10 years)
  issue    issue the console certificate and install it into Traefik
  renew    reissue when the certificate expires within 30 days or the
           appliance's LAN addresses changed (smolofis-web-cert.timer)
  status   report the CA fingerprint and the certificate's names and expiry

The CA's X.509 Name Constraints permit only smolofis.local, <hostname>.local
and the private IPv4 ranges, so a copied CA key cannot sign a certificate that
browsers accept for any other site. Constraints are fixed at init; private
ranges keep the CA valid when DHCP changes the appliance's address.

Files:
  /var/lib/smolofis/web-ca/          CA key and certificate (root, 0700)
  /var/lib/smolofis/web-ca-public/   CA certificate, Apple profile and
                                     fingerprint, served at /trust (0755)
  /var/lib/smolofis/coolify/proxy/certs/smolofis-console.{crt,key}
  /var/lib/smolofis/coolify/proxy/dynamic/smolofis-console-tls.yaml
"""
import argparse
import base64
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import uuid

ETC = Path(os.environ.get('SMOLOFIS_ETC', '/etc/smolofis'))
DATA = Path(os.environ.get('SMOLOFIS_DATA', '/var/lib/smolofis'))
DOMAIN_CONFIG = ETC / 'domain.json'
CA_DIR = DATA / 'web-ca'
PUBLIC = DATA / 'web-ca-public'
PROXY = DATA / 'coolify' / 'proxy'
LEAF_CRT = PROXY / 'certs' / 'smolofis-console.crt'
LEAF_KEY = PROXY / 'certs' / 'smolofis-console.key'
TLS_ROUTE = PROXY / 'dynamic' / 'smolofis-console-tls.yaml'
OPENSSL = os.environ.get('SMOLOFIS_OPENSSL', 'openssl')

PRIVATE_V4 = [ipaddress.ip_network(n) for n in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')]
# Interfaces whose addresses belong to containers or the tailnet, not the office LAN.
NOT_LAN = re.compile(r'^(lo|docker\d*|br-.*|veth.*|tailscale\d*|virbr\d*)$')
HOST = re.compile(r'[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?')
CA_DAYS, LEAF_DAYS, RENEW_SECONDS = 3650, 397, 30 * 86400


def require(condition, message):
    if not condition:
        raise ValueError(message)


def openssl(*args, input=None):
    result = subprocess.run([OPENSSL, *args], input=input, capture_output=True, timeout=60)
    require(result.returncode == 0, f'openssl {args[0]} failed: {result.stderr.decode(errors="replace").strip()[-300:]}')
    return result.stdout


def hostname():
    name = os.environ.get('SMOLOFIS_HOSTNAME') or socket.gethostname().split('.')[0].lower()
    require(HOST.fullmatch(name), f'unsupported hostname: {name!r}')
    return name


def custom_domain():
    """Return configured custom base_domain when tls.mode is web-ca, else None."""
    if not DOMAIN_CONFIG.exists():
        return None
    try:
        raw = json.loads(DOMAIN_CONFIG.read_text(encoding='utf-8'))
    except (OSError, ValueError):
        return None
    if not isinstance(raw, dict):
        return None
    tls = raw.get('tls')
    base = raw.get('base_domain')
    if isinstance(tls, dict) and tls.get('mode') == 'web-ca' and isinstance(base, str) and base:
        if re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+', base):
            if not base.endswith('.local'):
                return base
    return None


def dns_names(host):
    names = {'smolofis.local', f'{host}.local'}
    extra = custom_domain()
    if extra:
        names.add(extra)
        names.add(f'*.{extra}')
    return sorted(names)


def permitted_dns_names(host):
    names = {'smolofis.local', f'{host}.local'}
    extra = custom_domain()
    if extra:
        names.add(extra)
        names.add(f'.{extra}')
    return sorted(names)


def lan_addresses():
    """Private IPv4 addresses on the office LAN interfaces, sorted."""
    override = os.environ.get('SMOLOFIS_LAN_ADDRESSES')
    if override is not None:
        found = [ipaddress.ip_address(a) for a in override.split()]
    else:
        links = json.loads(subprocess.run(['ip', '-4', '-j', 'addr', 'show'], capture_output=True,
                                          check=True, timeout=10).stdout)
        found = [ipaddress.ip_address(info['local']) for link in links if not NOT_LAN.match(link['ifname'])
                 for info in link.get('addr_info', []) if info.get('scope') == 'global']
    return sorted({str(a) for a in found if any(a in net for net in PRIVATE_V4)},
                  key=ipaddress.ip_address)


def write(path, data, mode):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as handle:
        handle.write(data)
        temporary = Path(handle.name)
    temporary.chmod(mode)
    os.replace(temporary, path)


def fingerprint(pem):
    out = openssl('x509', '-noout', '-fingerprint', '-sha256', input=pem).decode()
    return out.strip().split('=', 1)[1].upper()


def mobileconfig(pem, host):
    der = openssl('x509', '-outform', 'DER', input=pem)
    data = base64.b64encode(der).decode()
    profile, payload = uuid.uuid4(), uuid.uuid4()
    permitted = ', '.join(permitted_dns_names(host))
    return f'''<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>PayloadCertificateFileName</key><string>smolofis-{host}-ca.crt</string>
      <key>PayloadContent</key><data>{data}</data>
      <key>PayloadDisplayName</key><string>SmolOfis web CA ({host})</string>
      <key>PayloadIdentifier</key><string>local.smolofis.{host}.web-ca.certificate</string>
      <key>PayloadType</key><string>com.apple.security.root</string>
      <key>PayloadUUID</key><string>{str(payload).upper()}</string>
      <key>PayloadVersion</key><integer>1</integer>
    </dict>
  </array>
  <key>PayloadDescription</key><string>Trusts HTTPS for the SmolOfis appliance {host} on your office network. It is limited to {permitted} and private network addresses.</string>
  <key>PayloadDisplayName</key><string>SmolOfis {host}</string>
  <key>PayloadIdentifier</key><string>local.smolofis.{host}.web-ca</string>
  <key>PayloadRemovalDisallowed</key><false/>
  <key>PayloadType</key><string>Configuration</string>
  <key>PayloadUUID</key><string>{str(profile).upper()}</string>
  <key>PayloadVersion</key><integer>1</integer>
</dict>
</plist>
'''.encode()


def ca_config(host):
    names = permitted_dns_names(host)
    lines = ['[req]', 'distinguished_name = dn', 'prompt = no', 'x509_extensions = v3_ca', '',
             '[dn]', 'O = SmolOfis', f'CN = SmolOfis web CA ({host})', '',
             '[v3_ca]', 'basicConstraints = critical, CA:TRUE, pathlen:0',
             'keyUsage = critical, keyCertSign, cRLSign', 'subjectKeyIdentifier = hash',
             'nameConstraints = critical, @constraints', '', '[constraints]']
    lines += [f'permitted;DNS.{i} = {name}' for i, name in enumerate(names)]
    lines += [f'permitted;IP.{i} = {net.network_address}/{net.netmask}' for i, net in enumerate(PRIVATE_V4)]
    return '\n'.join(lines) + '\n'


def publish(pem, host):
    write(PUBLIC / 'smolofis-ca.crt', pem, 0o644)
    write(PUBLIC / 'smolofis-ca.mobileconfig', mobileconfig(pem, host), 0o644)
    write(PUBLIC / 'fingerprint.txt', (fingerprint(pem) + '\n').encode(), 0o644)
    write(PUBLIC / 'permitted.txt', ('\n'.join(dns_names(host)) + '\n').encode(), 0o644)
    PUBLIC.chmod(0o755)


def init():
    require(not (CA_DIR / 'ca.key').exists(), f'the web CA already exists in {CA_DIR}')
    host = hostname()
    CA_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    CA_DIR.chmod(0o700)
    key = openssl('genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256')
    write(CA_DIR / 'ca.key', key, 0o600)
    with tempfile.NamedTemporaryFile('w', suffix='.cnf') as config:
        config.write(ca_config(host))
        config.flush()
        pem = openssl('req', '-x509', '-new', '-key', str(CA_DIR / 'ca.key'), '-sha256',
                      '-days', str(CA_DAYS), '-config', config.name)
    write(CA_DIR / 'ca.crt', pem, 0o644)
    publish(pem, host)
    return {'created': True, 'fingerprint_sha256': fingerprint(pem), 'permitted': permitted_dns_names(host)
            + [str(n) for n in PRIVATE_V4]}


def issue():
    require((CA_DIR / 'ca.key').exists(), 'run web-ca init first')
    host = hostname()
    names, addresses = dns_names(host), lan_addresses()
    key = openssl('genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256')
    with tempfile.TemporaryDirectory() as work:
        work = Path(work)
        (work / 'leaf.key').write_bytes(key)
        alt = ', '.join([f'DNS:{n}' for n in names] + [f'IP:{a}' for a in addresses])
        (work / 'leaf.ext').write_text('\n'.join([
            'basicConstraints = critical, CA:FALSE', 'keyUsage = critical, digitalSignature',
            'extendedKeyUsage = serverAuth', f'subjectAltName = {alt}',
            'subjectKeyIdentifier = hash', 'authorityKeyIdentifier = keyid']) + '\n')
        csr = openssl('req', '-new', '-key', str(work / 'leaf.key'), '-subj', '/O=SmolOfis/CN=smolofis.local')
        (work / 'leaf.csr').write_bytes(csr)
        leaf = openssl('x509', '-req', '-in', str(work / 'leaf.csr'), '-CA', str(CA_DIR / 'ca.crt'),
                       '-CAkey', str(CA_DIR / 'ca.key'), '-set_serial', '0x' + os.urandom(16).hex(),
                       '-days', str(LEAF_DAYS), '-sha256', '-extfile', str(work / 'leaf.ext'))
    ca = (CA_DIR / 'ca.crt').read_bytes()
    write(LEAF_KEY, key, 0o600)
    write(LEAF_CRT, leaf + ca, 0o644)
    # The default certificate also answers clients that send no server name,
    # which is what browsers do for https://<IP address>. Traefik watches only
    # this file, so the serial makes every reissue change it and reload.
    serial = openssl('x509', '-noout', '-serial', input=leaf).decode().strip()
    write(TLS_ROUTE, (
        f'# Written by smolofis-admin web-ca issue ({serial}).\n'
        'tls:\n  certificates:\n'
        '    - certFile: /traefik/certs/smolofis-console.crt\n'
        '      keyFile: /traefik/certs/smolofis-console.key\n'
        '  stores:\n    default:\n      defaultCertificate:\n'
        '        certFile: /traefik/certs/smolofis-console.crt\n'
        '        keyFile: /traefik/certs/smolofis-console.key\n').encode(), 0o644)
    publish(ca, host)
    return {'issued': True, 'names': names + addresses, 'days': LEAF_DAYS}


def leaf_addresses():
    text = openssl('x509', '-noout', '-ext', 'subjectAltName', '-in', str(LEAF_CRT)).decode()
    return sorted(re.findall(r'IP Address:([0-9.]+)', text), key=ipaddress.ip_address)


def leaf_dns_names():
    text = openssl('x509', '-noout', '-ext', 'subjectAltName', '-in', str(LEAF_CRT)).decode()
    return sorted(re.findall(r'DNS:([^,\s]+)', text))


def renew():
    if not (CA_DIR / 'ca.key').exists():
        return {'renewed': False, 'reason': 'no web CA'}
    reasons = []
    if not LEAF_CRT.exists():
        reasons.append('no certificate')
    else:
        expiring = subprocess.run([OPENSSL, 'x509', '-noout', '-checkend', str(RENEW_SECONDS), '-in',
                                   str(LEAF_CRT)], capture_output=True, timeout=30).returncode != 0
        if expiring:
            reasons.append('expires within 30 days')
        if leaf_addresses() != lan_addresses():
            reasons.append('LAN addresses changed')
        if leaf_dns_names() != dns_names(hostname()):
            reasons.append('DNS names changed')
    if not reasons:
        return {'renewed': False, 'reason': 'current'}
    return {**issue(), 'renewed': True, 'reason': ', '.join(reasons)}


def status():
    report = {'ca': (CA_DIR / 'ca.crt').exists(), 'certificate': LEAF_CRT.exists()}
    if report['ca']:
        report['fingerprint_sha256'] = fingerprint((CA_DIR / 'ca.crt').read_bytes())
    if report['certificate']:
        text = openssl('x509', '-noout', '-enddate', '-ext', 'subjectAltName', '-in', str(LEAF_CRT)).decode()
        report['not_after'] = re.search(r'notAfter=(.*)', text).group(1).strip()
        report['names'] = re.findall(r'(?:DNS|IP Address):([^,\s]+)', text)
        report['lan_addresses'] = lan_addresses()
    return report


def main(argv):
    parser = argparse.ArgumentParser(prog='smolofis-admin web-ca')
    parser.add_argument('command', choices=['init', 'issue', 'renew', 'status'])
    args = parser.parse_args(argv)
    try:
        result = {'init': init, 'issue': issue, 'renew': renew, 'status': status}[args.command]()
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        print(f'web-ca: {error}', file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
