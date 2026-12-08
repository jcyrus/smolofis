#!/usr/bin/env python3
"""Activate the locally opted-in console through the existing production gates."""

import json
from pathlib import Path
import stat
import subprocess
import sys


CONFIG = Path('/etc/smolofis')
ADMIN = '/usr/local/bin/smolofis-admin'
SYSTEMCTL = '/usr/bin/systemctl'


def main():
    marker = (CONFIG / 'console-autostart').lstat()
    if (not stat.S_ISREG(marker.st_mode) or stat.S_IMODE(marker.st_mode) != 0o600
            or (marker.st_uid, marker.st_gid, marker.st_nlink, marker.st_size) != (0, 0, 1, 0)):
        raise RuntimeError('Expected an empty root-owned 0600 console-autostart file')

    status = json.loads(subprocess.check_output([ADMIN, 'console-status'], timeout=5))
    if status.get('locked') is not False:
        print('Console enrollment is locked. Automatic startup skipped.')
        return

    with (CONFIG / 'directory-plan.json').open() as plan:
        if json.load(plan).get('bind_loopback') is not False:
            raise RuntimeError('Automatic startup requires a dedicated-only directory address')

    subprocess.run([SYSTEMCTL, 'start', 'smolofis-directory.service'], check=True, timeout=130)
    subprocess.run([ADMIN, 'console-setup-check'], check=True, timeout=15,
                   stdout=subprocess.DEVNULL)
    subprocess.run([SYSTEMCTL, 'start', 'smolofis-admin-worker.service',
                    'smolofis-console-https-preview.service'], check=True, timeout=30)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        # Avoid writing hostnames, directory configuration, or credential material to the journal.
        detail = str(error) if isinstance(error, RuntimeError) else 'Inspect local console setup and unit status.'
        print(f'SmolOfis console auto-start failed: {detail}', file=sys.stderr)
        sys.exit(1)
