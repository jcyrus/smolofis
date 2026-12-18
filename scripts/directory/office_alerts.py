"""One independent notification check. Only fixed event codes and an operator alias leave the device."""
import hashlib
import http.client
import json
import os
import re
import secrets
import ssl
import sys
import time
from urllib.parse import urlsplit

import office_schedule as schedule
from office_vault import CONFIG, require

SETTINGS = CONFIG / 'office-vault-alert.json'
CA = CONFIG / 'office-vault-alert-ca.pem'
MESSAGES = {
    'failed': 'The scheduled office backup failed.',
    'interrupted': 'The scheduled office backup was interrupted.',
    'overdue': 'The office recovery point is overdue.',
    'test': 'This is a SmolOfis backup notification test.',
}


def settings(ad):
    config = ad.read_json(SETTINGS, limit=4096, private=True)
    required = {'version', 'source', 'url'}
    require(type(config) is dict and required <= set(config) <= required | {'bearer', 'private_ca'}
            and type(config['version']) is int and config['version'] == 1
            and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,62}', config['source'])
            and type(config.get('private_ca', False)) is bool, 'Invalid alert settings')
    if 'bearer' in config:
        require(re.fullmatch(r'[A-Za-z0-9._~+/-]+=*', config['bearer']), 'Invalid bearer token')
    url = config['url']
    require(re.fullmatch(r'https://[!-~]+', url) and '#' not in url and '\\' not in url, 'Invalid HTTPS URL')
    target = urlsplit(url)
    require(target.hostname and target.username is None and target.port != 0
            and not target.netloc.endswith(':') and not target.path.startswith('//'), 'Invalid receiver')
    return config, target


def deliver(ad, config, target, events):
    # Never use proxy environment variables, follow redirects, or print response content.
    ca = None
    if config.get('private_ca'):
        ad.trusted(CA, private=True)
        ca = CA
    context = ssl.create_default_context(cafile=ca)
    path = target.path or '/'
    if target.query:
        path += '?' + target.query
    headers = {'Content-Type': 'application/json'}
    if 'bearer' in config:
        headers['Authorization'] = 'Bearer ' + config['bearer']
    body = dict(version=1, source=config['source'], events=events,
                message=' '.join(MESSAGES[name] for name in events))
    connection = http.client.HTTPSConnection(target.hostname, target.port, timeout=10, context=context)
    try:
        connection.request('POST', path, body=json.dumps(body).encode(), headers=headers)
        with connection.getresponse() as response:
            require(200 <= response.status < 300, 'Notification rejected')
    finally:
        connection.close()


def conditions(ad, now):
    report = schedule.status(ad)
    snapshot = schedule.verified_snapshot(report)
    events = {}
    if report['state'] in ('failed', 'interrupted'):
        started = report['started_at']
        require(type(started) is int and started > 0, 'Missing job time')
        events[report['state']] = started
    try:
        policy = schedule.validate_policy(ad.read_json(schedule.POLICY, limit=1024, private=True))
    except (OSError, ValueError, TypeError):
        # A broken policy must not suppress an independent job failure.
        if events:
            return events
        raise
    # Give the first backup one age window starting when the policy was installed.
    baseline = snapshot if snapshot is not None else int(schedule.POLICY.stat().st_mtime)
    require(0 < baseline <= now, 'Invalid recovery point time')
    if now - baseline > policy['max_age_hours'] * 3600:
        events['overdue'] = baseline
    return events


def notify(ad, config, target):
    directory = ad.ROOT / 'office-vault-alerts'
    ad.trusted(directory, directory=True, private=True)
    receipt = directory / 'delivered.json'
    try:
        previous = ad.read_json(receipt, limit=1024, private=True)
    except FileNotFoundError:
        previous = {}
    require(type(previous) is dict, 'Invalid notification receipt')
    current = {}
    for event, stamp in conditions(ad, int(time.time())).items():
        identity = [config['url'], config['source'], event, stamp]
        current[event] = hashlib.sha256(json.dumps(identity).encode()).hexdigest()
    pending = [event for event, key in current.items() if previous.get(event) != key]
    if pending:
        deliver(ad, config, target, pending)
    # Commit only after acceptance. Failed deliveries are retried on the next tick.
    if current != previous:
        tmp = directory / ('.receipt-' + secrets.token_hex(8))
        ad.exclusive(tmp, json.dumps(current).encode())
        try:
            os.replace(tmp, receipt)
            ad.sync_directory(directory)
        finally:
            tmp.unlink(missing_ok=True)
    return bool(pending)


def execute(ad, *, test=False):
    try:
        config, target = settings(ad)
        if test:
            deliver(ad, config, target, ['test'])
            print('Backup alert test accepted by the receiver.')
        elif notify(ad, config, target):
            print('Backup alert accepted by the receiver.')
        return 0
    except Exception:
        # URL paths, exception text and remote status lines can all carry credentials.
        print('Backup notification failed. Check the local report, alert settings and HTTPS receiver.',
              file=sys.stderr)
        return 1
