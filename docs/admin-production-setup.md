# Production console setup prerequisites

The Linux operator and application administrators need separate directory
accounts if they will use the admin console.

The following examples use a synthetic private directory namespace:

| Setting | Planned value |
|---|---|
| DNS domain | `example.internal` |
| AD realm | `EXAMPLE.INTERNAL` |
| Short domain | `EXAMPLE` |

ICANN reserved `.internal` for private-use applications in its
[29 July 2024 resolution](https://www.icann.org/en/board-activities-and-meetings/materials/preliminary-report-special-meeting-of-the-icann-board-29-07-2024-en).
This directory namespace is separate from the existing `smolofis.local` LAN
name and the production node's eventual Tailscale HTTPS name. No domain purchase
or workstation domain-join setup is required for this hosted-service scope.

## Read-only setup check

The candidate command is:

```sh
sudo smolofis-admin console-setup-check
```

It emits one JSON report with schema, scope, `prerequisites_passed`, and 14
checks containing stable IDs, pass/fail values and fixed next-step guidance.
It exits nonzero when prerequisites are incomplete. Missing configuration does
not abort the inventory early or cause public access to be enabled. The report
contains no passwords, tokens, cookie values, directory contents or raw errors.
Only root can invoke it. It accepts no alternate filesystem paths or shell
commands.

| Check | What it inspects |
|---|---|
| Installed appliance | Trusted installed-release marker |
| Saved machine identity | Trusted initialized runtime identity matches its saved copy |
| Local directory service | Native Samba AD service is active |
| Panel account | Dedicated non-root local account and matching primary group |
| Directory configuration | Bounded, root-owned configuration with strict schema |
| HTTPS origin | Exactly one configured origin is a canonical HTTPS hostname under `ts.net` |
| Directory material | Trusted valid CA, private reader secret and panel read/traverse access |
| Reader and group | Real certificate-verified LDAPS bind, matching naming context and existing administrator group |
| Enrollment | Device/config binding is valid, unlocked and panel-readable |
| Local audit | Root-owned 0600 single-link local audit log |
| Panel audit | Panel-owned 0600 single-link log with trusted traversable parent directories |
| Operation journal | Protected, machine-bound journal is readable and not busy |
| Service files | Reviewed-unit/drop-in file presence/ownership and exact panel UID setting |
| Private transport | Intended node online, matching HTTPS certificate domain and empty existing Serve/Funnel configuration |

The command does not create files, initialize or recover journals, provision
accounts, modify DNS, join a tailnet, install units, enable listeners, or start
services. The LDAPS probe performs a reader bind and searches only; it makes no
directory changes. Filesystem ownership/mode inspection and service-file presence
do not replace actual service-hardening or extended-ACL acceptance. A successful
inventory is a pre-start prerequisite report, not production enablement approval.
The existing `console-access-check` is still required against a running enrolled
loopback backend before starting the private HTTPS listener.

## Remaining provisioning work

Run the read-only preflight on the target appliance and use the results to
select the required provisioning steps.

| Order | Work | Pending checks |
|---|---|---|
| 1 | Rehearse native Samba AD provisioning and recovery using the planned private namespace. Verify DNS, address stability, LDAPS trust and certificate renewal. | Directory service, panel directory configuration, directory CA and reader secret |
| 2 | Verify the dedicated directory reader and administrator group, then enroll an administrator through the protected prompt. | LDAPS reader and administrator group, device enrollment |
| 3 | Provision the protected audit logs and operation journal. Install the reviewed backend, worker and HTTPS units using the appliance's panel UID. | Local audit, panel audit, operation journal, service files |
| 4 | Connect the production node to the owner's tailnet, verify connected DNS and HTTPS, and configure the canonical MagicDNS origin. | Private HTTPS origin, private transport |

Use the disposable VM for provisioning and recovery rehearsal. Production work
requires an approved maintenance window and owner participation for tailnet
connection and enrollment. Before enabling the console, verify backup and
restore, reboot, signed upgrade and fallback, local lockdown, and connected DNS.

### Opt in to console startup after reboot

An image with the console auto-start timer ships the private services and leaves
them inactive on a fresh installation. After completing the setup above, ensure
the dedicated directory address is in a persistent network profile and that
the directory plan sets `bind_loopback` to `false`. If the LDAP hostname requires
a local mapping, put a root-owned, mode `0644` hosts file in
`/etc/smolofis/console-hosts`. The console and its startup checks use that file
without changing the appliance's `/etc/hosts`.

With the directory running and the existing Serve configuration empty, run
`sudo smolofis-admin console-setup-check`. If using `console-hosts`, run that
check with the file bound over `/etc/hosts` in a private mount namespace. After
the check passes, create the persistent opt-in file:

```sh
sudo install -o root -g root -m 0600 /dev/null /etc/smolofis/console-autostart
```

On the next boot, the auto-start service checks enrollment, starts the dedicated
directory, and runs the setup check before requesting private HTTPS. The HTTPS
unit runs its own access check against the loopback console before opening Serve.
An incompatible configuration or existing Serve/Funnel route blocks startup.
Check `journalctl -u smolofis-console-autostart.service` if the console does not
come up. To disable future automatic starts, remove the opt-in file. To close
the current HTTPS endpoint, stop `smolofis-console-https-preview.service`.

Native client access, identity lifecycle and private HTTPS have lab acceptance
recorded elsewhere. Those checks do not imply that production provisioning is
already installed or enabled. Never point production at the disposable lab
realm or reuse its users, certificate authority or test passwords.

### Keep existing SMB shares reachable

An isolated Debian lab ran standalone Samba and a Samba directory on separate
addresses using port 445. DNS returned the directory address and LDAP service
record. Certificate-verified LDAPS, guest reads, authenticated writes and an
offline directory restore passed. The file shares stayed reachable while the
directory was stopped for restore.

Before applying this layout on an appliance, confirm its file-service bindings,
including loopback, against the directory unit's bindings. Rehearse the exact
address plan on an installed image and verify the existing UNC paths from a
client through directory start, stop and recovery.

## Gitea directory login and migration review

An isolated dev.101 appliance passed Gitea 28.2.0 sign-in with verified LDAPS
and an explicit app access group. An ordinary directory user gained no
administrator privileges or access to the legacy user's private repository.
The fixture refused a directory login with the same email as an existing local
account. An explicit change of authentication source preserved the account ID
and username, repository ID and owner, commit history, issue attribution, SSH
access, and personal API token. The former local password was rejected.

Before changing a real account, review its immutable directory GUID, directory
login, existing Gitea account ID and username, and the intended LDAP source ID.
Keep repository permissions in Gitea and record the pre-change repository IDs
and owners. Agree on a recovery window and verify a pre-migration backup. The
Gitea 28.2.0 edit API treats `source_id: 0` as no source change, so that edit
cannot return a migrated account to local authentication.

## Managed shared folders preview

Use a disposable Samba domain member. Create a dedicated local system account
named `smolofis-share-data` with a non-login shell, and a root-owned mode
`0755` backing directory at `/srv/smolofis-shares`. Install the candidate
admin wrapper at `/usr/local/bin/smolofis-admin` and the Python helper at
`/usr/local/lib/smolofis/shared-folders-member.py`. Install the matching
`scripts/shares/member_backup.py` alongside the helper as `member_backup.py`.
Both Python files must be root-owned and mode `0644`.
Add `include = /etc/samba/smolofis-shares.conf` to the member's `[global]`
section as its sole include. The first managed change creates the include.

Set `/etc/smolofis/shared-folders-member.json` to root ownership and mode
`0600`. Its fields are `version` (`1`), `server` (the file server name or
IPv4 address reachable from client computers), `domain` (the Samba workgroup),
and `group_sids` (the approved directory group SIDs). The member checks those
SIDs with Winbind and uses the SIDs themselves in Samba access lists. Samba
handles authenticated SMB group authorization. The dedicated local account
owns and accesses the files under each private directory.

```sh
sudo smolofis-admin shared-folders-member create reports --read <reader-sid> --write <writer-sid>
sudo smolofis-admin shared-folders-member set-access reports --read <reader-sid>
sudo smolofis-admin shared-folders-member inventory
sudo smolofis-admin shared-folders-member unshare reports
```

`set-access` replaces the complete group list. Omitting all grants leaves the
folder private. Changing access or unsharing asks Samba to close connections to
that share. Unsharing leaves the files in the backing directory, where the
same share name can reuse them. The command validates the candidate with
`testparm` and restores the previous configuration if Samba rejects a control
command. Recheck access before telling users to reconnect after such a failure.

To publish an inventory, save the member's `inventory` JSON and transfer it to
the panel through a trusted administrative channel. Install it atomically at
`/etc/smolofis/shared-folders.json` with root ownership and mode `0644`.
Signed-in administrators see the publication age, configured group access, and
Windows and macOS addresses in Shared Folders. Publish a fresh inventory after
changes.

### Member backup and recovery

Run these commands as a local administrator on the original Debian 13 Samba
member. The remote share-management account cannot run them. This is a
separate maintenance operation from the appliance's nightly backup. For a
coordinated recovery point, pause file and directory changes until both
backups have finished and record their timestamps together.

The snapshot includes the contents of `/srv/smolofis-shares`, including
folders retained after unsharing. It excludes independently configured
shares such as a separate `[Office]` path, the domain join, and application
data. Keep the original member configuration and account mappings. Use
dedicated storage with Linux ACLs and extended attributes. All files and
directories must belong to the dedicated share account and group. Links,
special files, set-ID bits and nested mounts are refused.

1. Arrange downtime for **all SMB shares on this member**. Disconnect clients,
   stop local writers and prevent automatic restarts. Keep Winbind and the
   directory available. On the standard systemd member, stop the file service
   with `sudo systemctl stop smbd.service`. The helper leaves it stopped.
2. Take a snapshot and list the UTC timestamps and saved folder names.

   ```sh
   sudo smolofis-admin shared-folders-member backup
   sudo smolofis-admin shared-folders-member backups
   ```

3. For recovery, first preserve the current files separately. Select the
   timestamp and one folder. **Restore replaces the entire folder**, including
   changes since the snapshot. Other folders stay in place.

   ```sh
   sudo smolofis-admin shared-folders-member restore 20261216T030000Z reports --yes
   ```

4. Review file ownership, ACLs and current group memberships before reconnecting
   users. Numeric ACL entries need the same identity mappings. If SMB was
   previously running, start it with `sudo systemctl start smbd.service` and
   test access with fresh reader, writer and unauthorized sessions.

Backups are private directories under `/var/backups/smolofis-shares`. Plan
space for each full snapshot and a staged copy of the selected folder.
Retention and off-host copies are manual. Protect the complete timestamp
directory, including its index, and preserve numeric ownership, timestamps,
ACLs and extended attributes in transit. The index detects corruption.
Only use trusted copies because a replacement index could also be altered.

Restore checks the member and domain SIDs, server name, Samba configuration,
share publication state and group grants. It leaves the current access
configuration in place and refuses differences. Investigate any change before
attempting recovery. File hashes cover contents, paths, modes, numeric owners,
modification times, ACLs and extended attributes. A verified copy replaces
an existing folder using atomic directory exchange on the same filesystem.
If verification fails after the exchange, the helper attempts to swap back.

After interruption or an ambiguous result, keep writers offline. Preserve
both the live folder and `/srv/smolofis-shares/.member-restore` for inspection.
The staged folder may contain the displaced original. Further management
and backup operations are blocked until an administrator resolves that
directory. Incomplete backups named `.partial-*` are excluded from listings.

### Live inventory and browser changes in the lab

Prepare the authenticated management console and worker journal first. On the
member, create a dedicated system SSH account named `smolofis-shares` with
a locked password and a shell that can run the forced command. Configure sshd
to accept public-key authentication only for this account, disable forwarding
and TTY allocation, and read the account's authorized keys from a root-owned
path. Add the controller's dedicated public key to that file using this format.

```text
restrict,command="sudo -n /usr/local/bin/smolofis-admin shared-folders-member remote" ssh-ed25519 <controller-public-key>
```

Give the SSH account only this sudo grant in a root-owned mode `0440` sudoers
file. Validate the sshd and sudoers configuration before enabling the account.

```sudoers
smolofis-shares ALL=(root) NOPASSWD: /usr/local/bin/smolofis-admin shared-folders-member remote
```

On the panel, install these files under `/etc/smolofis` with root ownership
and mode `0600`.

| File | Contents |
| --- | --- |
| `shared-folders-ssh.json` | `{"version":1,"address":"10.83.0.20"}` with the site's private member IPv4 address |
| `shared-folders-ssh-key` | The dedicated private key used by the worker |
| `shared-folders-known-hosts` | The member's verified SSH host public key, indexed by the same IP address |

Install the two optional `share-writes.conf` files from `config/systemd`
under the corresponding worker and console service drop-in directories. Add a
site worker drop-in with `IPAddressAllow=<member-ip>/32` in its `[Service]`
section. The worker drop-in denies other IP traffic. Reload systemd and restart
the opt-in preview units. On an ISO-installed preview, re-stage the manually
installed unit files and drop-ins after each boot. Enrollment, SSH configuration
and the journal use the appliance’s persistent directories. Keep the SSH host
key pinned when rotating credentials.

The Shared Folders page reads the member each time it loads. Use **Refresh
folders** after a change to see the current settings. Browser operations are
recorded in the worker journal and appear under **Service health → Recent
operations**. A revision conflict means the member declined the edit before
writing anything. An unconfirmed result requires checking the current folder
state and journal before trying again. Disable both share drop-ins to return
to the manually published inventory. Older panel builds do not recognize
these operation kinds and will stop reading a journal that contains them.

## Offboarding mapping review

On an appliance with the updated panel, root can review the service mappings
for a successful directory disable using its operation ID.

```sh
sudo smolofis-admin console-job-offboarding-plan <operation-id>
```

Store approved mappings in the root-owned, mode `0600` file
`/etc/smolofis/offboarding-mappings.json`. The mapping file accepts up to 256
accounts. Use the lowercase directory GUID recorded in the operation and its
directory username. Include a service entry for each account that has access
to that service. For Gitea, use the reviewed account ID, username and external
authentication source ID. For SMB, use the office account SID. This example
uses synthetic identifiers.

```json
{
  "version": 1,
  "accounts": [
    {
      "directory_guid": "abababababababababababababababab",
      "directory_username": "office-user",
      "smb_sid": "S-1-5-21-1-2-3-1000",
      "gitea": {"id": 17, "username": "legacy-git-user", "source_id": 2}
    }
  ]
}
```

The read-only command reports each service as `mapped` or `unmapped` for that
operation. Revocation execution requires checking the mapping against the live
service. Gitea browser sign-out also requires a planned maintenance window.

### Recording service results

Use the root-only history commands to record results for a completed directory
disable. `begin` freezes the reviewed mappings on the first attempt and stores
an `unknown` result before any service action. It returns an attempt ID.

```sh
sudo smolofis-admin console-job-offboarding-begin <operation-id> gitea
sudo smolofis-admin console-job-offboarding-status <operation-id>
```

To record a service result, supply a JSON object containing the returned
`attempt_id` and the service's typed `result` on standard input. The Gitea
result records the mapping, sign-in, API token and SSH key steps. The SMB
result records the mapping, session check and number of workers closed. Keep
the attempt ID with its result from execution through submission.

```sh
sudo smolofis-admin console-job-offboarding-record <operation-id> < receipt.json
```

An interrupted attempt stays visible with its last recorded evidence. Before
retrying, reconcile the service state and confirm that the earlier execution
has stopped. Pass that attempt's ID as the final argument to `begin`. The new
attempt preserves earlier results and uses the original mapping snapshot.
The status report groups the current outcomes by service and includes the
attempt history. Service execution and Gitea browser-session maintenance use
separate controls.

### Dispatching service revocation

`console-job-offboarding-run` verifies that the directory account is still
disabled, reserves an attempt, runs the selected service helper and records
the last complete receipt. Use the previous attempt ID as the final argument
when retrying an interrupted operation after reconciling the service state.

```sh
sudo smolofis-admin console-job-offboarding-run <operation-id> gitea
sudo smolofis-admin console-job-offboarding-run <operation-id> smb
```

The Gitea runner connects to the version-checked local API at
`127.0.0.1:3000`. On the appliance, set the current Gitea administrator
credential in `/etc/smolofis/offboarding-gitea.json` with fields `version`
(value `1`), `username` and `password`.

For SMB, set `version` (value `1`) and the approved member IP `address` in
`/etc/smolofis/offboarding-smb.json`. The appliance uses the dedicated key
`/etc/smolofis/offboarding-smb-key` and a verified host entry in
`/etc/smolofis/offboarding-known-hosts`. On the member, restrict that key for
the `smolofis-offboarding` account to the single forced command
`sudo -n /usr/local/bin/smolofis-admin offboarding-member`, with forwarding
and PTY disabled. Install the admin wrapper plus `offboarding-runner.py`,
`offboarding.py`, and `gitea_browser.py` from the candidate. Grant sudo access only to that forced
command. Authorize the directory short `domain` and `accounts` object mapping
usernames to approved SIDs in the member's
`/etc/smolofis/offboarding-member.json` with `version` set to `1`. Use root
ownership and mode `0600` for these configuration and credential files.

The isolated transport rehearsal on 2026-11-30 passed using the pinned SSH
command and two live SMB clients. An incorrect host key and a SID outside the
member allowlist left both clients connected. With the valid key and approved
SID, targeted offboarding disconnected the intended client after account
disable or group removal. The unrelated reader stayed connected in both cases.

### Office-wide Gitea browser sign-out

Run this step in the approved Gitea maintenance window after the targeted
Gitea revocation is verified. All browser users will need to sign in again.
Gitea web, Git and API access are interrupted during the stop and restart.
`console-job-offboarding-status` reports cleanup, restart, and health
independently.

```sh
sudo smolofis-admin console-job-offboarding-sign-out <operation-id> --confirm-office-sign-out
```

The supported appliance layout uses Gitea `28.2.0`, its SQLite database under
`/var/lib/smolofis/gitea`, memory-backed sessions, and
`LOGIN_REMEMBER_DAYS=0`. Apply the session settings through the site's Gitea
Compose override during an approved configuration window. Verify the target
mapping and confirm that backups and restores have finished. The appliance
serializes the sign-out, backup, restore and Compose start/stop operations.

The command checks the container, storage schema and prohibited account before
stopping Gitea. It expires remembered logins office-wide, clears the old file
session directory, and checks that the configured container starts with a new
healthy process. Cleanup failure still triggers a restart attempt. Use the
offboarding status and Gitea health to reconcile an uncertain attempt, then
append its attempt ID to the command for an explicit retry.

## Acceptance — 2026-11-11

Host validation passed 82 tests with one manual fixture ignored, plus Clippy,
formatting, ShellCheck and Python syntax checks. Nine native VM acceptance groups
passed with real LDAPS, reader/context/group failures, unsafe/inaccessible
secrets and logs, incorrect worker UID, locked enrollment, machine mismatch,
non-root denial and unchanged protected input inventories. Native evidence is
`production-preflight-819d0c829a`.

Main CI for dev.94 passed the BIOS/UEFI installed-image workflow, including the
packaged preflight check after signed upgrade and fallback.

### Standalone Office permissions

On an appliance with a standalone file server, enable the journal and opt in
with an empty marker on the data partition, then reload systemd and restart
the worker and private console:

```bash
sudo install -o root -g root -m 0600 /dev/null /etc/smolofis/office-permissions
sudo systemctl daemon-reload
sudo systemctl restart smolofis-admin-worker.service smolofis-console-preview.service
```

A systemd generator in the image (`smolofis-opt-ins`) applies the two
`office-permissions.conf` drop-ins from `config/systemd` whenever that marker is
an empty root-owned 0600 file. Do not copy the drop-ins into `/etc/systemd`: the
root filesystem's writable layer is a tmpfs, so they would be gone after the next
reboot. To turn the mode off, remove the marker, reload systemd and restart the
two units. If the private console's HTTPS unit stops with its backend, start it
again.
The console administrator signs in through the directory. The Office account
list comes from the standalone container's Samba password database.

This mode selects the local standalone backend for Shared Folders. It expects
the existing `smolofis-standalone-smb` container to bind mount the configuration
directory at `/config` or `/etc/samba`. The worker uses that directory’s
`smb.conf` for account lookup, validation and reload. It supports a default
configuration file or a direct `smbd` launch specifying that file explicitly.

Office at `/shares/office` must admit all enabled file-sharing accounts.
For a read-only-by-default share, the worker manages individual entries in its
write list and preserves group write grants. For a writable-by-default share
that names individual accounts in `valid users`, revoking write adds the
account to the read list. Granting write removes that exception. This layout
supports individual read exceptions and requires an empty write list.
Both layouts preserve host restrictions and SMB encryption. Public must allow guest reads at
`/shares/public`. The worker checks supported settings before editing Office.
It preserves group grants and checks access to the Office directory under the
effective Unix identity. Child files can have more restrictive ACLs.

Open **Shared Folders → Office**, find the account and grant or remove its
individual write access. Reconnect the SMB client to use the new permissions.
Service Health's recent operations show the administrator ID, account, action,
and result. After an unknown result, refresh Office and inspect the operation
before retrying. If the inventory is unavailable, check the container, its
configuration mount, the maintenance lock, and the policy above.

### People account changes

The People page lists office staff, with what each person can open, read-only
until account changes are opted in. Built-in directory accounts and groups sit
under **System accounts and groups**. The opt-in adds **Add person**, a
**No access / View / Edit** choice for each shared folder whose access follows
directory groups, and, for accounts created there, **Manage** with **Reset
password**, approved groups and **Disable account**. It needs a prepared directory
(`smolofis-admin directory-prepare`), a console enrollment, and the
journal:

```bash
sudo install -o root -g root -m 0600 /dev/null /etc/smolofis/directory-writes
sudo systemctl daemon-reload
sudo systemctl restart smolofis-admin-worker.service smolofis-console-preview.service
```

The same `smolofis-opt-ins` generator applies the two `directory-writes.conf`
drop-ins from `config/systemd` while that marker is an empty root-owned 0600
file. Confirm it took effect with
`systemctl show --property=Environment smolofis-console-preview.service`,
which lists `SMOLOFIS_DIRECTORY_WRITES=true`. To turn account changes off,
remove the marker, reload systemd and restart the two units. Accounts already
created stay in the directory.

Changing group membership also needs `/etc/smolofis/managed-groups.json`
(format in `docs/admin-ui-plan.md`). Without it, People can create, reset and disable
accounts but shows groups read-only. Accounts created here sign in to the
directory. They reach the Office share only after a directory-backed file
server serves it (below). The standalone file server keeps its own accounts.

### Directory-backed Office access in People

After a Samba domain member serves Office, the private console reads the
Office viewer and editor groups from the root-owned, mode `0644` file
`/etc/smolofis/office-groups.json`:
`{"version":1,"reader":"<guid>","writer":"<guid>"}`, two distinct lowercase
GUIDs that are also in `managed-groups.json`. `smolofis-admin office-migrate
cutover` writes it ([office file service](office-files.md)). The
`SMOLOFIS_OFFICE_READER_GUID` and `SMOLOFIS_OFFICE_WRITER_GUID` environment
pair overrides the file in lab fixtures. These must be dedicated Office groups. The member must admit both groups, allow
writes for the writer group, and grant corresponding filesystem access.
Opt in to [People account changes](#people-account-changes). Standalone
Office mode hides this directory-specific form.

People can then add a managed account to the viewing group and optionally
to the editing group. Changing back to viewing removes only the editing
membership. The worker uses the existing group operation journal. Reconnect
to Office with fresh directory credentials after a membership change.
