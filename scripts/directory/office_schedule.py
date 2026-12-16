"""Run one opt-in office vault job and report its outcome without credentials."""
from contextlib import contextmanager, redirect_stderr, redirect_stdout
from datetime import datetime, timezone
import fcntl
import json
import os
from pathlib import Path
import sys
import tempfile
import time
from types import SimpleNamespace

import office_recovery
import office_vault as vault
from office_vault import require

POLICY = vault.CONFIG / 'office-vault-schedule.json'
REPORT = 'office-vault-status.json'
LOCK = Path('/run/smolofis-office-vault.lock')
MAINTENANCE = Path('/run/smolofis-gitea-maintenance.lock')
HINTS = {
    'policy': 'Check the schedule file, owner, permissions and fields.',
    'maintenance': 'Check concurrent maintenance and unfinished directory recovery.',
    'repository': 'Check both vault credentials, pins and repository access.',
    'capture': 'Check the maintenance window, stopped writers, directory and member.',
    'selection': 'Check the latest local recovery point, age limit and system clock.',
    'upload': 'Check the local pair, member reachability, repository access and free space.',
    'retention': 'Check repository integrity and matched inventory before retrying retention.',
}


def validate_policy(data):
    require(type(data) is dict and set(data) == {'version', 'mode', 'max_age_hours', 'keep', 'prune'}
            and type(data['version']) is int and data['version'] == 1
            and data['mode'] in ('upload', 'capture') and type(data['prune']) is bool
            and all(type(data[key]) is int and data[key] > 0 for key in ('max_age_hours', 'keep')),
            'Invalid schedule')
    return data


def recent(name, hours, now):
    require(vault.STAMP.fullmatch(name), 'No completed office backup')
    point = datetime.strptime(name, '%Y%m%dT%H%M%SZ').replace(tzinfo=timezone.utc)
    require(0 <= now - point.timestamp() <= hours * 3600, 'Stale or future recovery point')


@contextmanager
def locked(path):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


@contextmanager
def quiet_children():
    # Restic, SSH and Docker diagnostics can contain private paths or host names.
    with open(os.devnull, 'w') as sink, redirect_stdout(sink), redirect_stderr(sink):
        saved = os.dup(2)
        try:
            os.dup2(sink.fileno(), 2)
            yield
        finally:
            os.dup2(saved, 2)
            os.close(saved)


def read(ad):
    try:
        return ad.read_json(ad.ROOT / REPORT, limit=4096, private=True)
    except FileNotFoundError:
        return {'state': 'never'}


def save(ad, report):
    with tempfile.NamedTemporaryFile(mode='w', dir=ad.ROOT, delete=False) as stream:
        tmp = Path(stream.name)
        try:
            json.dump(report, stream, sort_keys=True)
            stream.flush()
            os.fsync(stream.fileno())
            os.replace(tmp, ad.ROOT / REPORT)
            ad.sync_directory(ad.ROOT)
        finally:
            tmp.unlink(missing_ok=True)


def run(ad):
    previous = read(ad)
    report = dict(version=1, state='running', started_at=int(time.time()),
                  last_success=previous.get('last_success'), verified=False)

    def phase(name):
        report['phase'] = name
        save(ad, report)

    try:
        phase('policy')
        policy = validate_policy(ad.read_json(POLICY, limit=1024, private=True))
        report.update(mode=policy['mode'], keep=policy['keep'], prune=policy['prune'])
        phase('maintenance')
        with locked(MAINTENANCE), quiet_children():
            for path in (ad.RECOVERY, ad.PLAN.parent / '.directory-recovery'):
                require(not os.path.lexists(path), 'Interrupted recovery')
            phase('repository')
            client = vault.Vault(ad)
            machine = ad.machine_digest()
            client.inventory(machine)  # Fail before a disruptive capture if storage is unavailable.
            if policy['mode'] == 'capture':
                phase('capture')
                plan = ad.validate_plan(ad.read_json(ad.PLAN))
                name = office_recovery.execute(ad, plan, SimpleNamespace(command='office-backup'))
            else:
                phase('selection')
                root = ad.ROOT / 'office-backups'
                ad.trusted(root, directory=True, private=True)
                name = max((p.name for p in root.iterdir() if vault.STAMP.fullmatch(p.name)), default='')
            report['phase'] = 'selection'
            recent(name, policy['max_age_hours'], time.time())
            report['snapshot'] = name
            phase('upload')
            key = vault.transfer(ad, SimpleNamespace(action='store', name=name), client, machine)
            report['verified'] = True
            phase('retention')
            report['retention_candidates'] = client.prune(machine, policy['keep'], policy['prune'],
                                                          expected=(name, key))
    except Exception:
        hint = HINTS[report['phase']]
        report.update(state='failed', finished_at=int(time.time()), hint=hint)
        save(ad, report)
        print(f"Office vault failed during {report['phase']}. {hint}", file=sys.stderr)
        return 1
    finished = int(time.time())
    report.update(state='success', phase='complete', finished_at=finished,
                  last_success={'at': finished, 'snapshot': name})
    save(ad, report)
    print(f'Office vault verified {name}. Retention considered {report["retention_candidates"]} pairs for expiration.')
    return 0


def execute(ad, action):
    if action == 'run':
        with locked(LOCK):
            return run(ad)
    try:
        with locked(LOCK):
            report = read(ad)
            if report['state'] == 'running':
                report.update(state='interrupted', hint='Inspect both hosts before retrying.')
    except BlockingIOError:
        report = read(ad)
    print(json.dumps(report, sort_keys=True))
    return int(report['state'] in ('failed', 'interrupted'))
