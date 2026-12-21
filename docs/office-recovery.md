# Coordinated office backup and recovery

This opt-in preview covers one original appliance with a running native Samba
directory, its packaged SQLite Gitea and one separate joined Samba file
server. It restores all managed member folders, including retained unshared
folders. It leaves Coolify, deployed apps, standalone SMB, unmanaged file
shares, enrollment, operation history and runner files in place. Keep the
member join, Samba and Gitea configuration, numeric account mappings, service
credentials and access policies available separately.

Use a planned outage. The commands check service state and compare the
member files again before publishing a backup. The operator must isolate
clients and prevent changes throughout. A network interruption can leave the
two machines at different recovery points.

## Prepare the two hosts

1. Set up [managed folders](admin-production-setup.md#managed-shared-folders-preview)
   and verify [local member recovery](admin-production-setup.md#member-backup-and-recovery).
   Install the matching admin wrapper and both member Python files from this
   build. Keep Winbind available. Both hosts need working clocks and adequate
   space for the full snapshot and displaced originals.
2. Use a dedicated SSH account named `smolofis-recovery` on the member. This
   account can replace **every managed folder** during offline maintenance.
   Keep it separate from the inventory and share-editing account. Allow only
   the appliance's recovery key and source address. Disable password login,
   forwarding and TTYs. Use a root-controlled authorized keys file containing
   the following restricted entry, substituting the actual public key.

   ```text
   restrict,command="sudo -n /usr/local/bin/smolofis-admin shared-folders-member office" ssh-ed25519 <recovery-public-key>
   ```

   Grant only the following command in a root-owned mode 0440 sudoers file.
   Validate it with `visudo` before enabling the account.

   ```sudoers
   smolofis-recovery ALL=(root) NOPASSWD: /usr/local/bin/smolofis-admin shared-folders-member office
   ```

3. Provision these root-owned mode 0600 files in `/etc/smolofis` on the
   appliance. The address is the member's management IPv4 address on port 22.

   | File | Contents |
   | --- | --- |
   | `office-member.json` | For example, `{"address":"192.168.50.20"}` |
   | `office-member-key` | Dedicated SSH private key for unattended authentication |
   | `office-member-known-hosts` | A single OpenSSH host key entry for that address, verified at the member console |

   Ordinary appliance configuration backups can contain the private key.
   Protect those copies and their destinations accordingly.

## Maintenance window

Isolate clients, pause deployment jobs and directory writes, and prevent
automatic service restarts. Record the original service states. Leave the
directory running so that Winbind can verify SIDs. Keep local access to both
hosts. Stop other writers, then run the following on the member.

```sh
sudo systemctl stop smbd.service
```

On the appliance stop the console HTTPS preview, console preview and
administration worker if installed. Stop Gitea and its runner.

```sh
sudo docker stop smolofis-gitea-runner smolofis-gitea
sudo smolofis-backup office-backup
sudo smolofis-backup office-list
```

The command briefly stops and restarts the directory. It publishes the UTC
name only after the member confirms the saved index and current file hashes.
Keep the entire appliance directory under `/var/lib/smolofis/office-backups`
and its matching member directory under `/var/backups/smolofis-shares`.
The member timestamp in `office.json` may differ from the appliance name.
The manifest binds a random set ID, domain SID, Gitea settings digest,
archive hashes and member index digest. It detects mismatches and corruption.
Use only trusted backups. Local retention remains manual. Preserve numeric IDs,
modes, timestamps, ACLs and extended attributes.
The nightly job and `smolofis-backup push` cover the ordinary backup tree only.

## Restore a complete set

Use the same maintenance window. Preserve current data separately first.
**Restore replaces accounts, passwords, memberships, Gitea data and all
managed folder contents.** Review the [directory recovery precautions](directory-bootstrap.md#restore-the-local-directory).
Use the appliance timestamp from `office-list` in place of the example.

```sh
sudo smolofis-backup office-restore 20261216T030000Z --yes
```

A changed Gitea environment, different member or domain, changed grants,
unexpected folders or incomplete snapshot can prevent recovery. Investigate
differences before proceeding. Restore validates the staged database, clears
Gitea browser sessions and remembered logins, and checks the member before
replacing appliance files. After DNS, LDAPS and enrollment checks, the
member revalidates the set and stages all folders before exchanging them.
No SSH command accepts arbitrary file paths or shell input.

After success, check `sudo smolofis-admin directory-status`, file ACLs,
group memberships, identity mappings, repository permissions, API tokens
and SSH keys. Reapply revocations made after the snapshot. Start only the
previously running services while clients remain isolated. Check Gitea
health and repositories before starting the runner. Verify fresh SMB writer,
reader and denied sessions before reopening access.

## Interrupted operations

A failed backup can leave an unpaired member snapshot. Only completed sets
appear in `office-list`. A failed restore attempts to return the prior local
files and roll back completed member exchanges. If the member reply is lost,
the command cannot confirm the remote result. Keep writers offline and
preserve both machines' files, including any of these directories.

- Appliance `/var/lib/smolofis/.directory-recovery` and `/etc/smolofis/.directory-recovery`
- Member `/srv/smolofis-shares/.member-restore`

Check the appliance's `member-uncertain` record against the member index and
the selected manifest. Inspect the live and displaced trees and the directory
journal. Resolve each host's state before clearing staging directories or
retrying. Do not assume a failed operation left both hosts unchanged.

## Encrypted off-host storage

The optional `office-vault` commands use Restic over SFTP on a third machine.
The appliance and member send their own snapshots directly to separate
repositories. Run commands on the original appliance as root. The current
member helper can upload a completed backup with SMB online. Use the
maintenance window above for `fetch`. Both commands need a reachable member,
Winbind and the directory. Listing and retention contact the storage server
directly.

### Provision the vault

1. On a separate storage server create two SFTP-only accounts,
   `smolofis-vault` and `smolofis-member-vault`. Give each a separate
   chroot with a writable private home. Each repository uses the relative
   path `office` under that home. Enable only public-key authentication,
   disable forwarding and shell access, and restrict source addresses.
   Authorize a dedicated appliance public key on both accounts. Authorize
   the member's own dedicated key only on `smolofis-member-vault`.
2. Install Restic on the Debian 13 member. Install the current member helpers
   and `scripts/directory/office_vault.py` in `/usr/local/lib/smolofis` as
   `office_vault.py` with root ownership and mode 0644. The appliance image
   includes Restic and the helper.
3. Provision the following root-owned mode 0600 files in `/etc/smolofis`.
   Generate two independent random repository passwords and keep offline
   copies along with the appliance and member recovery information. The
   ordinary configuration backup excludes `office-vault-*`. Loss of the
   passwords can make the snapshots unrecoverable.

   | File | Hosts | Contents |
   | --- | --- | --- |
   | `office-vault-address` | Both | Storage server IPv4 address on port 22 |
   | `office-vault-known-hosts` | Both | OpenSSH entry for that IP verified at the storage server console |
   | `office-vault-key` | Both | Each host's own dedicated SSH private key |
   | `office-vault-password` | Appliance only | Appliance repository password, at least 32 random characters |
   | `office-vault-member-password` | Both | Member repository password, at least 32 random characters |

4. Initialize each new repository once. For existing repositories, use
   `list` to check access. The appliance can manage both repositories, so
   keep an additional independent storage-side copy protected from deletion
   by the upload credentials.

   ```sh
   sudo smolofis-backup office-vault init member
   sudo smolofis-backup office-vault init appliance
   ```

### Store and fetch a recovery point

After `office-backup`, use its appliance timestamp. Allow free space on each
host for a full verification restore beside its own backup directory.

```sh
sudo smolofis-backup office-vault store 20261216T030000Z
sudo smolofis-backup office-vault list
```

Each host restores its upload into temporary storage, verifies the contents
and metadata, and marks the snapshot verified. Listings pair the two verified
snapshots by set ID and restrict appliance records to this machine. Failed
uploads can leave unverified or unpaired snapshots. These do not count toward
retention. Check repository and host access, then retry the same timestamp.

To refill missing backup trees on the original hosts, run the following.

```sh
sudo smolofis-backup office-vault fetch 20261216T030000Z
sudo smolofis-backup office-list
```

Fetch validates both copies, refuses to overwrite conflicting local data and
publishes the appliance copy after the member confirms its copy. A failed
transfer can leave a verified member copy in place. Retry after resolving
the failure. Live services and files remain unchanged. To replace live data,
follow [restore a complete set](#restore-a-complete-set) separately.

### Retention

Preview a policy before applying it. The example keeps the seven newest
complete recovery points by appliance UTC timestamp. Choose a positive count
for your site. Off-host retention never expires local snapshots.

```sh
sudo smolofis-backup office-vault prune --keep 7
sudo smolofis-backup office-vault prune --keep 7 --yes
```

The confirmed command reads and checks both repositories, rechecks the list
and removes only the selected snapshot IDs, appliance first. It can take much
longer than listing. A missing peer or ambiguous timestamp blocks pruning.
An interruption between repositories may leave an extra member snapshot.
Inspect that snapshot against the surviving set IDs before any manual cleanup.

## Schedule off-host backups

The optional timer runs daily at 01:00 appliance local time. It skips missed
runs so booting during office hours cannot start a late capture. The existing
03:00 nightly job runs independently. Leave enough time for the upload,
verification and retention checks. Both jobs use the maintenance lock and
cannot run together.

First verify a manual upload and fetch on disposable data. Install the
matching member helper on the file server. The timer is packaged and enabled
but stays inactive without a schedule file. On the appliance, create
`/etc/smolofis/office-vault-schedule.json` as a root-owned mode 0600 file.
The following example opts into uploads and previews retention.

```json
{"version":1,"mode":"upload","max_age_hours":36,"keep":7,"prune":false}
```

Choose a mode according to when clients may be interrupted.

- **upload** selects the newest local coordinated backup. It reads only saved
  files on the member. Users can keep working. Continue to create recovery
  points with `office-backup` during maintenance windows. Uploading an older
  snapshot again does not make its data newer.
- **capture** creates and uploads a fresh coordinated recovery point. Arrange
  the [maintenance window](#maintenance-window) before every run. The directory
  briefly restarts. The job requires the console, worker, Gitea, runner and SMB
  file service to be stopped and leaves those services stopped. It refuses
  active writers it can detect. Operators remain responsible for isolation,
  service restarts and local disk capacity.

All five fields are required. Set `max_age_hours` and `keep` to positive
integers. A missing, future-dated or stale recovery point fails the job.
Choose an age limit that reflects how often the office needs new data.
Set `prune` to `true` only after reviewing a manual retention preview.
Deletion requires the uploaded timestamp and set ID to match the newest
verified pair. The [retention checks](#retention) apply on every deletion.
Local snapshots still need separate retention on both machines.

Start the timer after creating the policy. The timer checks for it on each
boot. To test the exact policy immediately, start the service in a suitable
window. A manual run can expire snapshots if pruning is enabled.

```sh
sudo systemctl start smolofis-office-vault.timer
systemctl list-timers smolofis-office-vault.timer
sudo systemctl start smolofis-office-vault.service
sudo smolofis-backup office-vault status
```

To suspend future runs, stop the timer and move the schedule file out of
`/etc/smolofis`. Let any active service finish. The policy is excluded from
ordinary configuration backup and restore along with the vault credentials.

### Check backup health

Sign in to the private administration console. **Office overview** shows
the current status under **Off-host backups**. Open **Service health** and
expand **Off-host backups** to copy the same diagnostic. The public panel
and core service count are unchanged.

The age is measured from the recovery point saved by the last successful
scheduled job. Repeating an upload never resets that clock. A status change
can take about 30 seconds to reach the console.

| Status | What to check |
| --- | --- |
| Verified | The last job verified both copies and the data is within `max_age_hours`. Continue to rehearse restores. |
| Overdue | The recovery point exceeds the configured age. Arrange a fresh capture and verify the upload. |
| Failed or Interrupted | Check the local report below. Inspect both hosts before retrying an interrupted job. |
| Timer stopped | A policy exists but the timer is inactive. Check the maintenance window before starting it. |
| Running or Awaiting first run | Check again when the job finishes. |
| Not scheduled | No policy file is present. Manual transfers are outside this check. |
| Unavailable | Inspect the policy, appliance clock and `smolofis-backup-health.timer` and `.service` units. |

The local sampler reads the private policy and job report without contacting
either repository. It shares only the job state, timer activity, snapshot
time and age limit with the panel through a temporary root-owned file.
The panel rejects samples older than 90 seconds. The check cannot detect
a remote copy deleted after verification. [HTTPS alerts](#opt-in-to-https-alerts)
run independently of the console.

### Check failures

The service exits unsuccessfully on failure. Review the last report and
system journal locally.

```sh
sudo smolofis-backup office-vault status
sudo journalctl -u smolofis-office-vault.service --no-pager -n 30
```

The status command reads the root-only report at
`/var/lib/smolofis/office-vault-status.json`. It returns a nonzero exit
status for a failed or interrupted run. Times are Unix seconds and snapshot
names are UTC. Monitor the timer and the age of `last_success.snapshot`
as well as the job result. A skipped timer event cannot write a report.

The report identifies the current or failed phase, retains the last complete
success, and records whether the upload was verified before a retention
failure. A configured preview reports the number of candidates without
deleting them. Inspect both hosts after an interrupted run. Check repository
access and remaining pairs before retrying a retention failure. For a
failed transfer after capture, use `office-vault store` with the recorded
timestamp to retry only that transfer. Reports and journal messages stay
on the appliance. External notifications require separate opt-in.

### Opt in to HTTPS alerts

Configure the [backup schedule](#schedule-off-host-backups) first. Choose a
receiver you control that accepts JSON over HTTPS and returns a 2xx status
when it accepts an event. The alert service checks the local job report
every five minutes. It runs independently of backups and the browser.

Create `/etc/smolofis/office-vault-alert.json` as a root-owned regular
file with mode 0600. Use a neutral alias for `source` because the appliance
sends it with every event. Start with a letter or digit and use up to
63 ASCII letters, digits, dots, underscores or hyphens.

```json
{
  "version": 1,
  "source": "office-1",
  "url": "https://alerts.example.org/hooks/office",
  "bearer": "REPLACE_WITH_RECEIVER_TOKEN"
}
```

Replace the example URL and token. Omit `bearer` if the receiver uses a
secret URL. Keep secrets out of command arguments. The client checks TLS
certificates and hostnames, connects directly and refuses redirects. For
a private CA, set `"private_ca": true` and install its trusted PEM bundle at
`/etc/smolofis/office-vault-alert-ca.pem` with owner root and mode 0600.
This bundle replaces system trust for this connection. Keep copies of both
files separately. The standard configuration backup excludes them.

The first command sends a real `test` message. Confirm receipt before
starting the timer. The timer also starts at boot when the alert file is
present. The first check runs about a minute after activation.

```sh
sudo smolofis-backup office-vault test-alert
sudo systemctl start smolofis-backup-alert.timer
systemctl list-timers smolofis-backup-alert.timer
sudo journalctl -u smolofis-backup-alert.service --no-pager -n 30
```

The service reports failed or interrupted jobs and overdue recovery
points. Age uses the last successful snapshot time. Before the first
success the grace period is `max_age_hours` from the schedule file's
modification time. Editing that policy resets this initial grace period.
The receiver gets only the version, alias, new event codes and a fixed
message. For example, a failed job and overdue data can appear together.

```json
{"version":1,"source":"office-1","events":["failed","overdue"],"message":"The scheduled office backup failed. The office recovery point is overdue."}
```

Check both hosts before retrying an `interrupted` backup. A private
local receipt suppresses repeat alerts across reboots. Each new failed
job can alert again. Rejected or timed-out deliveries retry on the next
check while the condition persists. A lost reply or receipt can lead to
a duplicate. A failure that clears between checks can go unreported.
An offline appliance cannot send notifications.

To stop notifications, stop `smolofis-backup-alert.timer`, let any active
delivery finish and move the alert configuration out of `/etc/smolofis`.
This leaves the backup schedule and local status checks intact.

### Check alert delivery

Sign in and check **Backup alerts** on **Office overview** or expand its
row under **Service health**. This check tracks scheduled HTTPS requests
separately from backup success. An overdue recovery point can have an
accepted alert. A receiver can also be unavailable while backups succeed.

| Status | Meaning and next step |
| --- | --- |
| Accepted | The receiver acknowledged the last scheduled request with HTTP 2xx. Check the receiver for downstream delivery. |
| Delivery failed | The last attempt was unconfirmed. Check connectivity, certificate trust and receiver settings. A persistent condition retries on the next check. |
| Last send failed | The condition cleared before another delivery. Check the receiver with the test command. |
| No alerts sent | Checks are running and there has been no scheduled send for this configuration. |
| Awaiting check | The active timer has yet to report a check for this configuration. |
| Timer stopped or Check overdue | Inspect the notification timer and service. The console flags a check older than 12 minutes. |
| Check failed or Unavailable | Inspect the local journal, configuration, backup report and health sampler. The console rejects samples older than 90 seconds. |
| Not configured or No schedule | The receiver configuration or the backup schedule is absent. |

The console refreshes from the local sampler about every 30 seconds.
Quiet checks preserve delivery times. Manual `test-alert` requests leave
scheduled history unchanged. The service saves the latest check, attempt
and acceptance in the root-only file
`/var/lib/smolofis/office-vault-alerts/status.json`. A change to the
receiver configuration starts a separate history. The console receives
only status codes, timer activity and times. Receiver URLs, credentials,
aliases, fingerprints and response bodies stay out of console diagnostics.
