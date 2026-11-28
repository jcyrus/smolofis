# Production console setup prerequisites

Production `192.168.1.17` runs dev.88 with administration disabled. It has no
production office directory, console directory configuration or enrollment yet.
The existing Linux operator and Gitea/Coolify application administrators do not
automatically become office directory accounts or console administrators.

The selected server-hosted directory uses a private local namespace:

| Setting | Planned value |
|---|---|
| DNS domain | `office.smolofis.internal` |
| AD realm | `OFFICE.SMOLOFIS.INTERNAL` |
| Short domain | `SMOLOFIS` |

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
| HTTPS origin | Canonical HTTPS hostname under `ts.net` |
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

1. Deliver native Samba AD and its persistent state/configuration through the
   appliance image and validate DNS, address stability, LDAPS trust and renewal.
2. Create the directory reader and dedicated console administrator group; enroll
   an actual office administrator using a protected password prompt.
3. Provision protected audit/journal paths and the reviewed backend, worker and
   HTTPS units with this appliance's actual panel UID.
4. Validate backup/restore, reboot, signed upgrade/fallback, local lockdown and
   connected production DNS before enabling console access.

Native client access, identity lifecycle and private HTTPS have lab acceptance
recorded elsewhere. Those checks do not imply that production provisioning is
already installed or enabled. Never point production at the disposable lab
realm or reuse its users, certificate authority or test passwords.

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
and PTY disabled. The member needs the admin wrapper and the two offboarding
Python files from the candidate. Grant sudo access only to that forced
command. Authorize the directory short `domain` and `accounts` object mapping
usernames to approved SIDs in the member's
`/etc/smolofis/offboarding-member.json` with `version` set to `1`. Use root
ownership and mode `0600` for these configuration and credential files.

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

The same validated Linux candidate was staged separately on production, SHA256
`99ebacde9d5e7c5211c307ee55ad4235ec641b11648d6cf5cf49a1eb298696a9`.
Three prerequisites passed: installed appliance, saved machine identity and panel
account. The other 11 remain blocked, starting with the missing office directory.
Configuration hashes were unchanged after the check, core services remained
ready, candidate units remained absent and administration endpoints stayed 404.
Evidence: `/var/lib/smolofis/console-preflight-preview.LUlYNZ/`. The installed
panel was not replaced and remains dev.88.

Main CI for dev.94 passed the BIOS/UEFI installed-image workflow, including the
packaged preflight check after signed upgrade and fallback.
