"""Office file service: a Samba domain member joined to the appliance directory.

Commands (root):
  render         write the member configuration from office-files.json
  join           join the member to the directory (one time, persistent)
  run            run the member in the foreground (systemd ExecStart)
  status         report configuration, join and container state as JSON
  migrate-plan   read the standalone file server and propose office-files.json

Inputs:
  /etc/smolofis/office-files.json     address, NetBIOS name, shares and groups
  /etc/smolofis/directory-plan.json   directory domain, host and address
Outputs:
  /etc/smolofis/office-files/         smb.conf, ACL list, resolver, Kerberos, hosts
  /var/lib/smolofis/office-files/     Samba state, including the machine secret
"""
import argparse
import configparser
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ETC = Path(os.environ.get('SMOLOFIS_ETC', '/etc/smolofis'))
DATA = Path(os.environ.get('SMOLOFIS_DATA', '/var/lib/smolofis'))
CONFIG = ETC / 'office-files.json'
PLAN = ETC / 'directory-plan.json'
RENDERED = ETC / 'office-files'
STATE = DATA / 'office-files'
ADMIN_SECRET = DATA / 'directory' / 'bootstrap-admin.secret'
IMAGE_RECORD = Path('/usr/share/smolofis/office-files-image')
CONTAINER = 'smolofis-office-files'
STANDALONE = 'smolofis-standalone-smb'

SHARE = re.compile(r'[A-Za-z][A-Za-z0-9_-]{0,31}')
GROUP = re.compile(r'[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}')
NETBIOS = re.compile(r'[A-Z0-9][A-Z0-9-]{0,14}')
DOMAIN = re.compile(r'[A-Z][A-Z0-9-]{0,14}')
DNS = re.compile(r'[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+')
HOST = re.compile(r'[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?')
RESERVED = {'global', 'homes', 'printers', 'ipc$', 'print$', 'netlogon', 'sysvol'}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read_json(path):
    try:
        return json.loads(path.read_text())
    except FileNotFoundError:
        raise ValueError(f'missing {path}') from None


def directory_plan(raw):
    require(raw.get('version') == 1, 'unsupported directory plan version')
    domain = raw.get('dns_domain', '')
    short = raw.get('short_domain', '')
    host = raw.get('hostname', '')
    require(isinstance(domain, str) and DNS.fullmatch(domain), 'invalid directory DNS domain')
    require(isinstance(short, str) and DOMAIN.fullmatch(short), 'invalid directory short domain')
    require(isinstance(host, str) and HOST.fullmatch(host), 'invalid directory hostname')
    address = ipaddress.ip_address(raw.get('address', ''))
    require(address.version == 4, 'the directory address must be IPv4')
    return {'domain': domain, 'realm': domain.upper(), 'short': short,
            'fqdn': f'{host}.{domain}', 'host': host, 'address': str(address)}


def office_config(raw):
    require(raw.get('version') == 1, 'unsupported office-files.json version')
    address = ipaddress.ip_address(raw.get('address', ''))
    require(address.version == 4 and not address.is_loopback, 'address must be a LAN IPv4 address')
    name = raw.get('netbios_name', '')
    require(isinstance(name, str) and NETBIOS.fullmatch(name), 'invalid netbios_name')
    networks = [str(ipaddress.ip_network(n, strict=True)) for n in raw.get('allowed_networks', [])]
    shares, seen = [], set()
    for item in raw.get('shares', []):
        share = item.get('name', '')
        require(isinstance(share, str) and SHARE.fullmatch(share), f'invalid share name: {share!r}')
        require(share.lower() not in RESERVED and share.lower() not in seen, f'duplicate or reserved share: {share}')
        seen.add(share.lower())
        path = Path(item.get('path', ''))
        require(path.is_absolute() and path == Path(os.path.normpath(path))
                and DATA in path.parents, f'{share}: path must be a folder under {DATA}')
        groups = {}
        for key in ('read_group', 'write_group'):
            value = item.get(key)
            require(value is None or (isinstance(value, str) and GROUP.fullmatch(value)),
                    f'{share}: invalid {key}')
            groups[key] = value
        guest = item.get('guest_read', False)
        require(isinstance(guest, bool), f'{share}: guest_read must be true or false')
        require(guest or groups['read_group'] or groups['write_group'],
                f'{share}: grant at least one group or guest reads')
        encrypt = item.get('encrypt', True)
        require(isinstance(encrypt, bool), f'{share}: encrypt must be true or false')
        hosts = [str(ipaddress.ip_address(h)) for h in item.get('hosts', [])]
        shares.append({'name': share, 'path': str(path), 'mount': f'/shares/{share.lower()}',
                       **groups, 'guest_read': guest, 'encrypt': encrypt, 'hosts': hosts})
    require(shares, 'configure at least one share')
    return {'address': str(address), 'netbios': name, 'networks': networks, 'shares': shares}


def render_files(office, plan):
    short = plan['short']
    qualified = lambda group: f'"@{short}\\{group}"'
    guest = any(share['guest_read'] for share in office['shares'])
    lines = [
        '# Generated by smolofis-admin office-files render. Edit office-files.json instead.',
        '[global]',
        f'    workgroup = {short}',
        f'    realm = {plan["realm"]}',
        '    security = ADS',
        '    server role = member server',
        f'    netbios name = {office["netbios"]}',
        '    idmap config * : backend = tdb',
        '    idmap config * : range = 3000-7999',
        f'    idmap config {short} : backend = rid',
        f'    idmap config {short} : range = 10000-999999',
        '    winbind use default domain = yes',
        '    winbind refresh tickets = yes',
        '    template shell = /usr/sbin/nologin',
        f'    interfaces = 127.0.0.1 {office["address"]}',
        '    bind interfaces only = yes',
        '    smb ports = 445',
        '    disable netbios = yes',
        '    server min protocol = SMB2_02',
        '    load printers = no',
        '    printing = bsd',
        '    printcap name = /dev/null',
        '    disable spoolss = yes',
        '    access based share enum = yes',
        '    inherit acls = yes',
        '    log level = 1 auth_audit:2',
    ]
    if guest:
        lines += ['    map to guest = Bad User', '    guest account = nobody']
    if office['networks']:
        lines += [f'    hosts allow = 127.0.0.1 {" ".join(office["networks"])}', '    hosts deny = ALL']
    acls = ['# path\tgroup\tpermissions']
    for share in office['shares']:
        readers = [g for g in (share['read_group'], share['write_group']) if g]
        lines += ['', f'[{share["name"]}]', f'    path = {share["mount"]}', '    read only = yes',
                  '    create mask = 0660', '    directory mask = 0770']
        if share['guest_read']:
            lines.append('    guest ok = yes')
        else:
            lines += ['    guest ok = no', f'    valid users = {" ".join(map(qualified, readers))}']
        if share['write_group']:
            lines.append(f'    write list = {qualified(share["write_group"])}')
            acls.append(f'{share["mount"]}\t{share["write_group"]}\trwx')
        if share['read_group']:
            acls.append(f'{share["mount"]}\t{share["read_group"]}\tr-x')
        if share['encrypt']:
            lines.append('    smb encrypt = required')
        if share['hosts']:
            lines += [f'    hosts allow = 127.0.0.1 {" ".join(share["hosts"])}', '    hosts deny = ALL']
    krb5 = '\n'.join([
        '[libdefaults]', f'    default_realm = {plan["realm"]}', '    dns_lookup_realm = false',
        '    dns_lookup_kdc = false', '', '[realms]', f'    {plan["realm"]} = {{',
        f'        kdc = {plan["fqdn"]}', f'        admin_server = {plan["fqdn"]}', '    }', '',
        '[domain_realm]', f'    .{plan["domain"]} = {plan["realm"]}', f'    {plan["domain"]} = {plan["realm"]}', ''])
    return {
        'smb.conf': '\n'.join(lines) + '\n',
        'office-files-acl.tsv': '\n'.join(acls) + '\n',
        'krb5.conf': krb5,
        'resolv.conf': f'search {plan["domain"]}\nnameserver {plan["address"]}\n',
        'hosts': f'127.0.0.1 localhost\n{plan["address"]} {plan["fqdn"]} {plan["host"]}\n',
    }


def write_atomic(path, text):
    path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile('w', dir=path.parent, delete=False) as handle:
        handle.write(text)
        temporary = Path(handle.name)
    temporary.chmod(0o644)
    temporary.replace(path)


def load():
    return office_config(read_json(CONFIG)), directory_plan(read_json(PLAN))


def render():
    office, plan = load()
    for name, text in render_files(office, plan).items():
        write_atomic(RENDERED / name, text)
    for folder in ('samba', 'cache'):
        (STATE / folder).mkdir(mode=0o700, parents=True, exist_ok=True)
    return office, plan


def image():
    override = os.environ.get('SMOLOFIS_OFFICE_FILES_IMAGE')
    if override:
        return override
    try:
        return IMAGE_RECORD.read_text().strip()
    except FileNotFoundError:
        raise ValueError('this image does not ship the office file service') from None


def docker_args(office, *, interactive=False, name=None):
    network = os.environ.get('SMOLOFIS_OFFICE_FILES_NETWORK', 'host')
    args = ['docker', 'run', '--rm', '--init']
    if interactive:
        args.append('-i')
    if name:
        args += ['--name', name]
    args += ['--network', network]
    if network != 'host':
        args += ['--ip', office['address']]
    for file, target in (('smb.conf', '/etc/samba/smb.conf'),
                         ('office-files-acl.tsv', '/etc/samba/office-files-acl.tsv'),
                         ('krb5.conf', '/etc/krb5.conf'), ('resolv.conf', '/etc/resolv.conf'),
                         ('hosts', '/etc/hosts')):
        args += ['-v', f'{RENDERED / file}:{target}:ro']
    args += ['-v', f'{STATE / "samba"}:/var/lib/samba', '-v', f'{STATE / "cache"}:/var/cache/samba']
    for share in office['shares']:
        args += ['-v', f'{share["path"]}:{share["mount"]}']
    return args + [image()]


def join():
    office, plan = render()
    secret = ADMIN_SECRET.read_bytes().strip() + b'\n'
    result = subprocess.run(docker_args(office, interactive=True) + ['join', plan['fqdn']],
                            input=secret, capture_output=True, timeout=120)
    sys.stderr.buffer.write(result.stdout + result.stderr)
    require(result.returncode == 0, 'joining the directory failed')
    return {'joined': True, 'netbios_name': office['netbios'], 'directory': plan['fqdn']}


def run():
    office, _ = render()
    for share in office['shares']:
        require(Path(share['path']).is_dir(), f'share folder {share["path"]} is missing')
    os.execvp('docker', docker_args(office, name=CONTAINER) + ['serve'])


def status():
    report = {'configured': CONFIG.exists(), 'joined': (STATE / 'samba/private/secrets.tdb').exists()}
    try:
        report['image'] = image()
        present = subprocess.run(['docker', 'image', 'inspect', report['image']], capture_output=True)
        report['image_present'] = present.returncode == 0
    except ValueError as error:
        report['image'], report['image_present'] = None, False
        report['problem'] = str(error)
    running = subprocess.run(['docker', 'inspect', '-f', '{{.State.Running}}', CONTAINER],
                             capture_output=True, text=True)
    report['running'] = running.stdout.strip() == 'true'
    if report['running']:
        trust = subprocess.run(['docker', 'exec', CONTAINER, 'wbinfo', '-t'], capture_output=True)
        report['trust_ok'] = trust.returncode == 0
    if report['configured']:
        try:
            load()
            report['config_valid'] = True
        except ValueError as error:
            report['config_valid'], report['problem'] = False, str(error)
    return report


# ---------------------------------------------------------------- migration --

def parse_samba(text):
    parser = configparser.ConfigParser(interpolation=None, strict=False,
                                       comment_prefixes=('#', ';'), inline_comment_prefixes=None)
    parser.optionxform = lambda option: ' '.join(option.lower().split())
    parser.read_string(text)
    return parser


def names(value):
    return [item.strip('"') for item in re.findall(r'"[^"]*"|\S+', value or '')]


def migrate_plan(conf_text, accounts, address=None):
    parser = parse_samba(conf_text)
    glob = parser['global'] if parser.has_section('global') else {}
    if address is None:
        found = [a for a in names(glob.get('interfaces', '')) if not a.startswith('127.')]
        address = found[0].split('/')[0] if found else None
    # Samba expresses a network restriction either as "hosts allow = ..." or
    # as "hosts deny = ALL EXCEPT ...". Both become allowed_networks.
    deny = names(glob.get('hosts deny', ''))
    excepted = deny[deny.index('EXCEPT') + 1:] if [d.upper() for d in deny[:2]] == ['ALL', 'EXCEPT'] else []
    networks = []
    for entry in names(glob.get('hosts allow', '')) + excepted:
        if entry.startswith('127.') or entry.upper() in ('ALL', 'EXCEPT'):
            continue
        try:
            network = str(ipaddress.ip_network(entry, strict=False))
        except ValueError:
            continue
        if network not in networks:
            networks.append(network)
    guest_account = glob.get('guest account', 'nobody')
    people = sorted(a for a in accounts if a != guest_account)
    shares, proposed, warnings = [], [], []
    for section in parser.sections():
        if section.lower() in RESERVED:
            continue
        options = parser[section]
        valid = [n for n in names(options.get('valid users')) if n != guest_account]
        writers = names(options.get('write list'))
        if options.get('read only', 'yes').lower() in ('no', 'false', '0') or options.get('writable', 'no').lower() in ('yes', 'true', '1'):
            writers = writers or valid or people
        readers = sorted(set(valid) - set(writers))
        guest = options.get('guest ok', 'no').lower() in ('yes', 'true', '1')
        hosts = [h for h in names(options.get('hosts allow')) if not h.startswith('127.')
                 and h.upper() not in ('ALL', 'EXCEPT')]
        shares.append({'name': section, 'path': options.get('path'), 'guest_read': guest,
                       'writers': writers, 'readers': readers, 'hosts': hosts,
                       'encrypt': options.get('smb encrypt', '').lower() in ('required', 'mandatory')})
        shared = [a for a in sorted(set(writers) | set(readers)) if a in people]
        if shared:
            groups = f'{section} Editors' if guest else f'{section} Editors or {section} Viewers'
            warnings.append(f'{section}: accessed through {", ".join(shared)}. Give each person '
                            f'a directory account and add them to {groups}. '
                            'The standalone logins do not carry over.')
        proposed.append({'name': section,
                         'path': f'{DATA}/standalone-smb/{section.lower()}',
                         'read_group': None if guest else f'{section} Viewers',
                         'write_group': f'{section} Editors' if writers else None,
                         'guest_read': guest,
                         'encrypt': shares[-1]['encrypt'],
                         'hosts': hosts})
    plan = {'version': 1, 'standalone': {'address': address, 'accounts': people,
                                         'guest_account': guest_account, 'shares': shares},
            'proposed_config': {'version': 1, 'address': address, 'netbios_name': 'SMOLOFIS-FILES',
                                'allowed_networks': networks, 'shares': proposed},
            'groups_to_create': sorted({g for s in proposed for g in (s['read_group'], s['write_group']) if g}),
            'warnings': warnings}
    return plan


def standalone_accounts():
    result = subprocess.run(['docker', 'exec', STANDALONE, 'pdbedit', '-L', '-s', '/config/smb.conf'],
                            capture_output=True, text=True, timeout=20)
    require(result.returncode == 0, 'could not list standalone accounts')
    return [line.split(':', 1)[0] for line in result.stdout.splitlines() if ':' in line]


def main(argv):
    parser = argparse.ArgumentParser(prog='smolofis-admin office-files')
    parser.add_argument('command', choices=['render', 'join', 'run', 'status', 'migrate-plan'])
    args = parser.parse_args(argv)
    try:
        if args.command == 'render':
            office, plan = render()
            result = {'rendered': str(RENDERED), 'shares': [s['name'] for s in office['shares']],
                      'directory': plan['fqdn']}
        elif args.command == 'join':
            result = join()
        elif args.command == 'run':
            run()
            return 1
        elif args.command == 'status':
            result = status()
        else:
            conf = (ETC / 'standalone-smb' / 'smb.conf').read_text()
            result = migrate_plan(conf, standalone_accounts())
    except (ValueError, OSError, subprocess.SubprocessError) as error:
        print(f'office-files: {error}', file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
