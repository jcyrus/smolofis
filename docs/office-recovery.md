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
Use only trusted backups. Retention and off-host copies for these sets are
manual. Preserve numeric IDs, modes, timestamps, ACLs and extended attributes.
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
