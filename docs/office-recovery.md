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
repositories. Run commands on the original appliance as root. Use the
maintenance window above for `store` and `fetch`. Keep the member reachable
with SMB stopped and Winbind running. Listing and retention contact the
storage server directly. None of these commands starts or stops services.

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
for your site. Retention is explicit and never expires local snapshots.

```sh
sudo smolofis-backup office-vault prune --keep 7
sudo smolofis-backup office-vault prune --keep 7 --yes
```

The confirmed command reads and checks both repositories, rechecks the list
and removes only the selected snapshot IDs, appliance first. It can take much
longer than listing. A missing peer or ambiguous timestamp blocks pruning.
An interruption between repositories may leave an extra member snapshot.
Inspect that snapshot against the surviving set IDs before any manual cleanup.
