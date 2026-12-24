# Offline native office directory bootstrap

`sudo smolofis-admin directory-prepare` prepares an isolated native Samba AD
data tree on an installed appliance. `sudo smolofis-admin directory-status`
reports the offline bootstrap state. The image ships the bootstrap and Samba
provisioning packages with the distribution Samba units masked. Preparation
leaves the host resolver and Samba service state untouched. Use a disposable
installed test appliance until the lifecycle and recovery gates pass.

The sample namespace is `example.internal`, realm
`EXAMPLE.INTERNAL`, short domain `EXAMPLE`. The directory controller's
internal host name is `smolofis-dc`; its name must differ from the short domain.
This does not rename the appliance's existing LAN/mDNS identity.

## Fixed inputs and storage

The public maintenance commands are `directory-prepare` and `directory-status`.
Bootstrap requires local root, a
trusted installed-appliance marker, a mounted ext4/XFS/Btrfs data filesystem and
an explicit root-owned plan at `/etc/smolofis/directory-plan.json`:

```json
{
  "version": 1,
  "dns_domain": "example.internal",
  "short_domain": "EXAMPLE",
  "hostname": "smolofis-dc",
  "address": "10.83.0.10",
  "forwarder": null
}
```

Replace the lab address with an address assigned to the target appliance. Verify
address stability and DNS forwarding before starting the directory. `null` does not configure a
public DNS forwarder. Plans reject ambiguous/unknown fields, invalid names,
mDNS suffixes, public/loopback DC addresses and invalid/self-referential
forwarders. No default plan is copied into production.

Set the optional `bind_loopback` field to `false` before provisioning when a
standalone file service already owns loopback port 445. In this mode, Samba AD
binds only to the dedicated directory address. Plans that omit the field still
bind loopback. An existing plan is tied to its provisioned directory state, so
changing the field on a prepared appliance requires a migration.

Data stays under `/var/lib/smolofis/directory`, mode 0700. The controller's
configuration and databases are created beneath `domain/`; target paths are
stable rather than renamed after provision. The break-glass Administrator
password is generated in-process and retained in the root-only
`bootstrap-admin.secret`. It is passed directly to Samba's Python API, never
through command arguments, environment variables or public output. Provisioning
output is redirected to a private log. The candidate requires the tested Samba
4.22 API, with native SYSVOL ACLs and RFC2307 support explicitly selected.

The Samba operation is based on its supported
[domain-provision and SYSVOL verification tools](https://www.samba.org/samba/docs/current/man-html/samba-tool.8.html)
and the installed native provisioning API. This candidate intentionally has a
version guard; an API upgrade needs renewed acceptance.

### Password policy

A new directory sets the minimum and maximum password age to 0: people can
replace a password they were given straight away, and passwords do not expire.
Samba's own defaults are one day and 42 days. Expiry would also stop the
console's directory reader account, and with it every console sign-in. The
other rules keep Samba's defaults: at least 7 characters, complexity on, and
the last 24 passwords refused.

Preparation never changes an existing directory. To give one the same policy,
run this on the appliance:

```bash
data=/var/lib/smolofis/directory/domain
sudo samba-tool domain passwordsettings set --min-pwd-age=0 --max-pwd-age=0 \
  --configfile="$data/etc/smb.conf" -H "$data/private/sam.ldb"
```

## State and interruption behavior

A persistent owner-only lock serializes preparation/status. A synced state file
records an operation ID, plan and machine digests, and `preparing`, `failed` or
`prepared`. Generated files/directories are synced before the prepared state
is committed. Domain GUID/SID metadata and required prepared artifacts are
checked before reusing an existing result.

Identical successful preparation returns the existing result without rewriting
its secret or directory identity. A changed plan, foreign machine identity,
unsafe control file, unknown existing directory, missing artifact or interrupted
attempt is refused. Failure retains private partial evidence. After SIGKILL,
status reports `interrupted` without rewriting the underlying `preparing`
record. No operation is automatically replayed and no data is automatically deleted.

The summary's `service_started_by_command` and `dns_changed_by_command` describe
the command's effects. They are not live service-health claims. A prepared data
tree is not an operating production directory or permission to expose it.

## Validation and next integration

Run the standard-library plan checks on the host:

```sh
python3 -m unittest discover -s scripts/directory -p 'test_*.py'
```

The native harness uses the existing guarded full-kernel VM, real ext4 storage,
an isolated mount namespace, a temporary appliance marker and a separate new
AD tree. Native filesystem acceptance currently covers ext4; the other accepted
filesystem types need their own acceptance before production use. Existing global Samba configuration/data are bound read-only during
the test. It checks real provisioning, SYSVOL native ACLs, protected credentials,
unchanged host configuration, idempotence, foreign/changed inputs, missing or
unsafe artifacts, failure retention and SIGKILL/no-replay behavior:

```sh
python3 scripts/dev/identity/vm/lab.py check-office-bootstrap
```

The BIOS and UEFI installed-image jobs prepare a disposable directory and check
its identity and SYSVOL ACLs after signed upgrade and failed-slot fallback. The
jobs also exercise explicit service start and stop using a temporary address and
private CA. A passing run is required to accept these changes.

## Explicit service startup

The image ships `smolofis-directory.service` disabled. On an installed test
appliance, prepare the directory, assign its planned address, and create
`/etc/smolofis/directory-tls` as root with mode 0700. Put the private trust CA in
`ca.pem`, the server certificate in `cert.pem`, and its matching unencrypted key
in `key.pem`. Each file is root-owned with mode 0600. Issue the certificate for
TLS server use with the DC's full internal name in its DNS subject alternative
name. Keep the CA signing key outside the appliance.

Run `sudo systemctl start smolofis-directory.service`. Startup checks the
prepared state, assigned address, and certificate before launching Samba. The
start job succeeds after a verified TLS handshake on port 636 and the directory
returns its LDAP SRV and planned IPv4 records over UDP and TCP DNS. The
service does not change the host resolver. For trial clients, direct queries for
the office zone to the DC and trust the CA separately. To stop the directory,
run `sudo systemctl stop smolofis-directory.service`.

For a trial renewal, stage the replacement set in a private sibling directory
on the `/etc/smolofis` mount with the same ownership and modes. Stop the
service, swap the complete certificate directory, and start the service again.
Retain the previous still-valid set until the restart passes. A rename from
`/var/lib/smolofis` to `/etc/smolofis` crosses a mount boundary on the appliance.

## Installed-image recovery rehearsal — 2026-11-30

An isolated BIOS VM installed signed dev.101 and provisioned the intended
`example.internal` namespace using a synthetic private address. The
packaged service refused startup without the assigned address and with a leaf
certificate for the wrong DNS name. It verified the planned address and LDAP
SRV record over UDP and TCP, and the console preflight verified the LDAPS
reader and administrator group. Local enrollment refused the reader and
accepted the synthetic administrator. A manually issued replacement leaf under
the same CA preserved LDAPS and DNS readiness.

With the directory stopped, the rehearsal archived the directory tree, plan,
and TLS files with numeric ownership, ACLs, and extended attributes. It moved
the original trees aside and extracted the archive to the original paths on
the same VM. The restored directory recovered the domain and account GUIDs and
SIDs, group membership, replacement certificate, and native SYSVOL ACLs.
The retained console enrollment still verified against the restored directory.
The fixture preserved the guest resolver, hosts file, and global Samba
configuration and stopped the directory at the end.

Automatic certificate renewal and production access remain pending.

## Nightly directory backup

`sudo smolofis-backup run` and the nightly service use the same backup path.
If the local directory data tree is absent, the backup format is unchanged.
Otherwise the command checks the prepared state and its binding to the plan
and appliance while holding the lock used by local directory changes. A busy
lock, an incomplete setup or an uncertain service state prevents publication.

For an active directory, allow a brief interruption to directory DNS,
sign-ins and new client connections. The job stops the directory, archives
the offline tree, releases the lock and starts the unit again. The start
includes the unit's LDAPS and DNS probes. A stopped directory stays stopped,
including a prepared directory awaiting its first TLS installation.
Samba can report exit 127 after a normal stop. The helper treats that exit
as offline only when systemd reports an exited main process and zero main
and control PIDs. It leaves an existing failure record intact. Inspect the
directory journal if the shutdown was unexpected.

The backup folder contains `directory.tar.gz` and `directory.tar.gz.sha256`.
The archive uses paths relative to the appliance root. It contains the
directory data tree, including account and group databases, SYSVOL, native
ACLs, extended attributes, numeric ownership, bootstrap state and administrator
secret. It also contains the plan, directory TLS material and managed group
policy when configured. Protect all copies as credentials.

From a completed backup folder, check the archive without extracting it.

```sh
sha256sum --check directory.tar.gz.sha256
gzip -t directory.tar.gz
tar -tzf directory.tar.gz >/dev/null
```

If the job fails, inspect `journalctl -u smolofis-backup.service` and
`systemctl status smolofis-directory.service`. A failed archive still triggers
a restart attempt for a previously active directory. After a hard interruption,
check service state before retrying. Unpublished `.partial-*` folders may remain.

The application restore command skips the directory snapshot. When a directory
is present, it also skips the plan, TLS directory and managed group policy in
older configuration archives. Other device configuration, including console
settings, still follows the application restore flow. Check enrollment and
service mappings before reopening administration. This same-appliance snapshot
does not cover files on a separate Samba member or automate controller replacement.

## Restore the local directory

Use this procedure on the original single-controller appliance during a
maintenance window. The original machine identity, directory plan, bootstrap
record and Samba configuration must still match the backup. Use a trusted
backup from `smolofis-backup list` with both directory files intact. The
checksum detects corruption. It cannot authenticate a replacement archive.

**Restoring rewinds passwords, account status and group memberships.**
An account disabled since the snapshot can regain access. Isolate directory
clients and pause dependent applications until you review those changes.
Keep a separate copy of current data and retain local console or SSH access.

1. Stop the private HTTPS service, console preview and administration worker
   if running. Prevent automatic startup during maintenance. Record which
   services should be restarted. Directory recovery leaves these services off.
2. Run the following command as the appliance operator, replacing the example
   timestamp with the selected backup name.

   ```sh
   sudo smolofis-backup restore-directory 20261216T030000Z --yes
   ```

3. Check `sudo smolofis-admin directory-status`. For a previously running
   controller, verify `systemctl status smolofis-directory.service`. A
   previously stopped controller stays offline. After starting it in isolation,
   verify DNS and LDAPS before allowing clients to reconnect.
4. Check console enrollment, review disabled users and recent password and
   group changes, and verify application mappings and member access. Reapply
   required revocations before restoring client connectivity. Start only the
   administration services that were enabled before maintenance.

The command validates the saved domain SID and GUID against the staged
database and checks SYSVOL ACLs in a private mount namespace. It checks the
TLS set when present and refuses to drop existing TLS or managed group files
if the snapshot lacks them. It replaces the directory tree and saved TLS and
group policy using local renames on each mount. It keeps the matching plan,
local enrollment, operation history and application data. A running controller
must pass DNS and LDAPS startup checks. An unlocked enrollment also requires
the retained reader and administrator group to pass the console check when
the directory is running. Recovery leaves locked enrollment locked.

If replacement or verification fails, the command attempts to return the
original files and service state. Check the command output and directory
journal. After an interruption or failed rollback, preserve both
`/var/lib/smolofis/.directory-recovery` and `/etc/smolofis/.directory-recovery`.
The `previous` tree and `previous-*` configuration entries hold displaced
originals. Keep clients isolated and inspect both mounts before manual repair.
Backup and restore refuse to proceed while these work directories remain.

## Acceptance — 2026-11-12

Five host plan-validation tests passed. The final candidate passed 12 native
checks with real Samba 4.22 provisioning and native SYSVOL ACL verification,
protected credentials, unchanged global configuration, idempotence, invalid
plans/machine state/artifacts/secret modes, retained failures and SIGKILL
interruption with no replay. Evidence:
`/var/lib/smolofis-identity-machine-lab/office-bootstrap-39ae454a07/report.json`.
The harness removed its temporary mount namespace/appliance marker; the existing
M0 directory remains running. Production was not touched.
