# Office file service (directory member)

The office file service shares folders with SMB using each person's directory
account. It is a Samba domain member that runs in a container on the appliance
and joins the appliance's own directory. Access to each share comes from
directory groups, so one password covers files, Gitea and the console.

It replaces the standalone file server, which has its own password database.
The image ships with the appliance, and the service ships **disabled**. Moving
an existing office onto it is a separate, planned migration.

## Status

Proven:

- in the [local lab](#local-lab), against a real Samba AD directory: joining,
  group-based read and write, denial for people outside the groups, per-share
  client restrictions, required encryption, guest reads, inherited group
  access on new files, and serving again after a stop without a new join;
- on an installed appliance in the [install test](#install-test): the shipped
  image and unit serve again, with the same machine account, after a signed
  A/B update and after a rollback. Passed on BIOS and UEFI in CI run
  50747416398;
- in the [migration lab](#migration-lab): prepare, refusal while groups
  are empty, cutover with access to files from before the migration, exact
  rollback of modes and ACLs, and a second cutover;
- with the native macOS SMB client (macOS 27.3, 2026-12-22,
  [macOS check](#native-macos-check)): editors create, read and delete on an
  SMB 3.1.1 session with encryption required (AES-128-GCM), viewers read but
  cannot create or delete, people outside both groups are refused, guests read
  Public but cannot write.

Not yet proven:

- the native Windows client against this service. M4 proved Windows 11
  against a member on a separate machine; this needs a Windows machine on the
  lab or appliance network;
- the migration on an installed appliance. The [migration lab](#migration-lab)
  proves prepare, cutover, rollback and a second cutover against a
  standalone server shaped like a real appliance's; the install test does not
  run it yet.

## Configuration

`/etc/smolofis/office-files.json`, owned by root:

```json
{
  "version": 1,
  "address": "192.168.1.17",
  "netbios_name": "SMOLOFIS-FILES",
  "allowed_networks": ["192.168.1.0/24", "192.168.2.0/24"],
  "shares": [
    {
      "name": "Office",
      "path": "/var/lib/smolofis/standalone-smb/office",
      "read_group": "Office Viewers",
      "write_group": "Office Editors",
      "encrypt": true,
      "hosts": ["192.168.2.59", "192.168.1.7"]
    },
    {
      "name": "Public",
      "path": "/var/lib/smolofis/standalone-smb/public",
      "read_group": null,
      "write_group": "Public Editors",
      "guest_read": true,
      "encrypt": false
    }
  ]
}
```

| Field | Meaning |
|---|---|
| `address` | The LAN IPv4 address the service listens on, besides loopback. It must not be the directory's address. |
| `netbios_name` | The member's computer name in the directory. Up to 15 characters: `A-Z`, `0-9`, `-`. |
| `allowed_networks` | Networks that may connect at all. Omit to allow any network. |
| `shares[].path` | A folder under `/var/lib/smolofis`. |
| `read_group`, `write_group` | Directory groups. Members of either can read; only `write_group` can write. |
| `guest_read` | Anyone may read without signing in, and every directory account (`Domain Users`) may read after signing in. |
| `encrypt` | Require SMB encryption (default `true`). Clients older than SMB 3 are refused. |
| `hosts` | Only these client addresses may use the share. |

The directory domain, host and address come from
`/etc/smolofis/directory-plan.json`. `render` writes `smb.conf`, the share
ACL list, resolver, Kerberos and hosts files to `/etc/smolofis/office-files/`,
and `connection.json`: the address, the domain for user names and the shares,
which the console's People and Shared folders pages show. The service renders on every start.
Samba's state, including the machine account secret, is kept in
`/var/lib/smolofis/office-files/` on the data partition.

On start, the service grants each share's groups access on the share folder,
with inherited defaults for new files and folders. It does not change existing
files; the migration does that once. Shares migrated before guest-read
shares granted `Domain Users` read need `office-files grant-signed-in-read`
once, after the service restarts with the new configuration.

## Commands

```bash
sudo smolofis-admin office-migrate plan      # read-only: propose a configuration from the standalone server
sudo smolofis-admin office-files render      # validate office-files.json and write the member configuration
sudo smolofis-admin office-files join        # join the directory once, with the directory administrator secret
sudo smolofis-admin office-files status      # configuration, image, join, container and trust state as JSON
sudo systemctl start smolofis-office-files.service
sudo smolofis-admin office-files grant-signed-in-read            # dry run: checks the service, lists the shares
sudo smolofis-admin office-files grant-signed-in-read --confirm  # give Domain Users read on existing files
```

`grant-signed-in-read` gives `Domain Users` read on every file and folder in
guest-read shares that has no entry for that group. It does not touch other
entries or the ACL mask, so access an administrator narrowed stays narrowed,
and it skips symbolic links. It runs inside the serving container and uses its
directory connection; a second winbindd on the same state would disturb the
serving one. Both the dry run and `--confirm` refuse when the service is
stopped or was started with an older ACL list than `office-files.json`
renders (restart it first). Only one grant runs at a time; after a timeout it
may still be running, and running it again later skips files already done.

The image enables `smolofis-office-files.service`, but it starts only when
`/etc/smolofis/office-files.json` and the join secret under
`/var/lib/smolofis/office-files/` both exist. Both live on the data partition,
so the service keeps running after a signed update or a rollback. A
`systemctl enable` link would not survive: `/etc/systemd` belongs to the
system slot. To turn the service off for good, stop it and move
`office-files.json` aside.

`office-migrate plan` reads the standalone `smb.conf` and its account names
(not passwords). It prints the current shares, the accounts that use them, a
proposed `office-files.json`, the directory groups to create, and a warning for
each share that people reach through a shared login.

The standalone server and the office file service cannot both listen on the
same address. Use the migration below instead of starting the service by hand
on an appliance that still runs the standalone server.

## Migrating from the standalone server

Each step is a dry run that reports what it would do unless you add
`--confirm`. People keep their share addresses: the member serves the same
share names from the same address and folders.

1. **Prepare** (no interruption):

   ```bash
   sudo smolofis-admin office-migrate prepare            # review
   sudo smolofis-admin office-migrate prepare --confirm
   ```

   This creates the planned directory groups (for example `Office Editors`,
   `Office Viewers`, `Public Editors`) and adds them to
   `/etc/smolofis/managed-groups.json`, so the console may manage their
   members. It writes the proposal to `/etc/smolofis/office-files.pending.json`
   and joins the member. The standalone server keeps serving. Edit the pending
   file before cutover to change share groups or hosts, then run prepare again.
   The service does not start from the pending file, so a reboot cannot start
   it next to the standalone server.

2. **Give people access.** Create a personal directory account for each person
   in the console's People page and add them to the share groups with **Edit
   group membership**. Account and membership changes need the
   [People account changes](admin-production-setup.md#people-account-changes)
   opt-in (`/etc/smolofis/directory-writes`). Without it, use
   `sudo samba-tool group addmembers "Office Editors" <user> --configfile=/var/lib/smolofis/directory/domain/etc/smb.conf`.
   The shared standalone login does not carry over.

3. **Cut over** during a maintenance window:

   ```bash
   sudo smolofis-admin office-migrate cutover            # review the access each share will have
   sudo smolofis-admin office-migrate cutover --confirm
   ```

   Cutover refuses while a share would have nobody with access, or nobody who
   can write (override with `--allow-empty-groups`). It backs up the standalone
   container's settings, its `smb.conf` and the mode and POSIX ACLs of every
   file in the shares to `/var/lib/smolofis/office-files/migration/<time>/`.
   Then it stops the standalone container and turns off its restart policy,
   grants the share groups on the files already in each share, moves the
   pending file to `office-files.json` and starts the service. If the member
   does not serve with a trusted directory connection within two minutes, it
   rolls back on its own.

   Once the member serves, cutover hands the console over. It removes the
   `/etc/smolofis/office-permissions` marker, so Shared Folders stops editing
   the stopped standalone server. It writes `/etc/smolofis/office-groups.json`
   with the Office share's viewer and editor group GUIDs, so People shows an
   **Office: No access / View / Edit** choice for each person. Then it reloads
   systemd and restarts the admin worker and the private console (and starts
   the HTTPS console again if it was running). If this step fails, file
   access stays on the member and the result's `console_warning` says what to
   do by hand.

4. **Roll back** if needed:

   ```bash
   sudo smolofis-admin office-migrate rollback --confirm
   ```

   This stops the member and moves `office-files.json` back to the pending
   file. It restores the files' modes and ACLs from the backup, then starts the
   standalone container with its original restart policy. It puts the
   console back as it was: the `office-permissions` marker returns and
   `office-groups.json` is removed or restored. Files created after
   cutover stay. The standalone accounts and passwords come back unchanged,
   because cutover only stops that container.

Clients reconnect after cutover and after rollback. A Mac user who signs in but
is not in a share's groups sees "Operation timed out"
([native macOS check](#native-macos-check)).

## Signing in

People sign in as `<SHORT DOMAIN>\<username>`, for example `SMOLOFIS\hongtien`,
or as `hongtien@office.smolofis.internal`. A bare `hongtien` is refused: macOS
then sends the domain `.`, which a Samba domain member resolves to its own
local accounts (`source3/auth/auth_sam.c`), and the directory accepts only its
own domain name, its realm or a blank domain. NTLMv2 binds the domain the
client sent into the password proof, so neither the member nor the directory
can substitute the right one. People shows each person's user name and the
Windows and macOS addresses of every share.

## Local lab

```bash
scripts/dev/office-files-lab.sh        # build, run every check, clean up
scripts/dev/office-files-lab.sh keep   # leave the lab running
scripts/dev/office-files-lab.sh down   # remove a kept lab
```

The lab needs Docker; on macOS, use OrbStack. It provisions a disposable
Samba AD directory with three people and three groups, then runs
`scripts/shares/office_files.py` unchanged inside a controller container that
shares the Docker socket. Lab state lives under `/var/lib/smolofis-office-lab`
on the Docker host, inside the OrbStack VM on macOS, because folders shared
from macOS do not support POSIX ACLs.

### Migration lab

```bash
scripts/dev/office-migrate-lab.sh        # run every check, clean up
scripts/dev/office-migrate-lab.sh keep   # leave the lab running
scripts/dev/office-migrate-lab.sh down   # remove a kept lab
```

It runs a standalone server like a real appliance's: one shared `office`
login, an encrypted Office share limited to one client host, and Public for
guests. It seeds files as `office` and makes Office private to its owner.
Then it runs `office_files.py migrate-*` unchanged and checks each step: the
standalone server serves through prepare, cutover refuses empty groups,
viewers read the old files only through the new group grants, the old login
is refused after cutover and works again after rollback, and modes and ACLs
match the pre-cutover snapshot. A signed-in viewer reads Public but cannot
write it, and `office-files grant-signed-in-read` restores read access on a
file that lacks the `Domain Users` entry while the member serves, without
putting back an entry the administrator removed or changing the mask. The lab removes production-named containers
only when they are on its own network.

### Native macOS check

```bash
scripts/dev/office-files-lab.sh keep
scripts/dev/office-files-macos.sh
scripts/dev/office-files-lab.sh down
```

`office-files-macos.sh` mounts the lab's shares with `mount_smbfs` and checks
them as each person. OrbStack does not route the lab subnet to macOS, so two
socat forwarders carry the connection from `127.0.0.1:1445` through the lab
directory container's network namespace. The member sees the client at the
directory's address, which the Office share allows. Only transport is
forwarded; sign-in, encryption and file operations are the macOS client's own.

A person outside the share's groups signs in, and then the share connection
is refused with `NT_STATUS_ACCESS_DENIED`. macOS retries that refusal and
reports "Operation timed out", not a permission error. The script confirms the
denial in the member's log. Expect the same message when someone without
access tries to connect from a Mac.

## Install test

`scripts/install-test-iso.sh` runs `scripts/dev/office-files-ci.sh` inside the
installed appliance:

- `setup`, before the signed update: starts a disposable directory container
  that stands in for the appliance directory, using the appliance's own
  directory plan and bootstrap administrator secret. The test keeps
  `smolofis-directory.service` disabled. It then writes `office-files.json`,
  runs `smolofis-admin office-files join`, starts the shipped unit and checks
  access.
- `verify`, after the updated slot boots and again after the rollback: the
  unit started on its own, the member kept the same machine account in the
  directory, `office-files status` is healthy, and access is unchanged.

The stand-in directory image (`scripts/shares/OfficeLabDirectory.Dockerfile`)
is built on the test host and never ships.
