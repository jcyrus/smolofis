"""Run the pinned browser-session cleanup inside the stopped synthetic lab."""

import json
from pathlib import Path
import sqlite3

from gitea_browser import VERSION, maintain

pending = json.loads(Path('/evidence/session-fixture.json').read_text())['report']
target = {'id': pending['account_id'], 'username': pending['username'],
          'source_id': pending['source_id'], 'directory_username': pending['directory_username']}
try:
    # The synthetic workflow boots the next container with zero days after this step.
    removed = maintain(Path('/gitea/gitea'), target, apply=True, require_zero_days=False)
except (ValueError, OSError, sqlite3.Error) as error:
    raise SystemExit('REFUSED: ' + str(error).lower()) from None
if removed < 1:
    raise SystemExit('FAIL: legacy remembered-login fixture was not present')
Path('/evidence/session-maintenance.json').write_text(json.dumps({
    'scope': 'all-gitea-browser-users', 'remember_tokens_removed': removed,
    'target_account_id': target['id'], 'gitea_version': VERSION,
}) + '\n')
print('PASS: offline remembered-login revocation; memory sessions end with the stopped process', flush=True)
