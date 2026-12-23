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
CONSOLE_UNITS = ('smolofis-admin-worker.service', 'smolofis-console-preview.service',
                 'smolofis-console-https-preview.service')


def console_running():
    # The setup check refuses a non-empty Tailscale Serve configuration, which the
    # running console's own HTTPS preview holds, so a started console must be detected first.
    return subprocess.run([SYSTEMCTL, 'is-active', '--quiet', *CONSOLE_UNITS],
                          timeout=10).returncode == 0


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

    if console_running():
        print('Console is already running.')
        return

    subprocess.run([SYSTEMCTL, 'start', 'smolofis-directory.service'], check=True, timeout=130)
    subprocess.run([ADMIN, 'console-setup-check'], check=True, timeout=15,
                   stdout=subprocess.DEVNULL)
    try:
        subprocess.run([SYSTEMCTL, 'start', 'smolofis-admin-worker.service',
                        'smolofis-console-https-preview.service'], check=True, timeout=30)
    except subprocess.SubprocessError:
        # systemctl can lose its D-Bus connection during boot after the units started.
        if not console_running():
            raise


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
        # Avoid writing hostnames, directory configuration, or credential material to the journal.
        detail = str(error) if isinstance(error, RuntimeError) else 'Inspect local console setup and unit status.'
        print(f'SmolOfis console auto-start failed: {detail}', file=sys.stderr)
        sys.exit(1)
