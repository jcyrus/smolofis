# Office access implementation plan

This plan makes the existing administration console usable by a small office
without SSH or Tailscale. It does not replace the console. It changes who can
reach it, how they sign in, and what each person sees. The
[admin UI tracker](admin-ui-plan.md) remains the record for M1–M6; this plan
adds six steps on top of that work.

## Starting point

Observed on the installed appliance `smolofis` (`0.1.0-dev.124`, slot
`system-a`) on 2026-12-21:

- The console runs only on `127.0.0.1:8091` and is published through
  Tailscale Serve at `https://smolofis.tail72ba9d.ts.net/console`.
  `src-dashboard/src/config.rs` rejects any non-loopback console bind.
  `http://192.168.1.254/console` returns 404 because port 80 routes to the
  classic panel.
- The classic panel answers on the LAN through Coolify's Traefik catch-all
  route (`scripts/smolofis-firstboot.sh`, `smolofis-panel.yaml`). `/` and
  `/api/state` return host telemetry to anyone on the network without
  signing in. Port 8090 itself is correctly closed to the LAN.
- Sign-in uses the directory group `SmolOfis Console Administrators`, whose
  only member is `console-admin`. The directory also holds `cyrus` and
  `console-reader`.
- File sharing runs in the `smolofis-standalone-smb` container (host network,
  `192.168.1.17:445`, shares `office` and `public`) with its own password
  database. The directory's Samba listens on `192.168.1.254`. Staff therefore
  have one password for files and a different one for Gitea and the console.
- The console's `SMOLOFIS_OFFICE_PERMISSIONS` drop-ins are not installed, so
  Shared Folders cannot manage the standalone shares.
- `/etc/smolofis/directory-tls` holds `ca.pem` and `cert.pem` but not the CA
  private key, plus two stray macOS `._ca.pem` and `._cert.pem` files. The
  appliance cannot issue new certificates from the directory CA.

## Principles

1. Reuse the console, its sessions, CSRF checks, throttling, audit and
   enrollment. Do not start a second UI.
2. The tailnet route keeps working through every step.
3. Each step ships behind its own flag, off by default, until the installed
   BIOS and UEFI suites pass. The flag then defaults on for new installs.
4. Nothing an office worker needs requires a terminal. Root-only recovery
   over SSH stays available as the last resort.

## Dependencies

```text
1 Close the anonymous panel ──┐
                              ├─> 3 LAN HTTPS console ──> 4 Staff self-service ──> 5 First-run wizard
2 One identity for files ─────┘                                                    6 App catalog (after 3)
```

Step 2a (enabling the standalone drop-ins on the existing appliance) needs no
code and can happen today.

---

## Step 1 — Close the anonymous LAN panel

**Goal:** an unauthenticated LAN visitor learns that a SmolOfis appliance is
here and how it is doing, and nothing else.

Implemented on branch `feature/public-landing`:

- [x] Decide telemetry access per request from the TCP peer address
      (`handlers::Exposure`). Full access requires a loopback peer or a
      session already verified by the authentication guard. A missing peer
      address fails closed. Traefik forwards from a Docker bridge address, so
      LAN visitors never count as local. `main.rs` serves with
      `into_make_service_with_connect_info`.
- [x] Deciding by peer instead of bind address keeps loopback tools
      working: `smolofis-update`'s readiness check, an SSH tunnel to port 8090,
      and the private console behind Tailscale Serve.
- [x] Visitors without access get `templates/landing.html`: product name,
      plain-language state (`Starting up`, `Running normally`,
      `Needs attention`, `Running from USB`) and Gitea and Coolify links. No
      hostname, address, disk, memory, version or Tailscale IP.
- [x] `GET /api/status` returns only `phase` and each core service's `id` and
      `health`. Gitea and Coolify already answer on their own public ports,
      so service health reveals nothing new.
- [x] `GET /api/state` returns 404 to visitors without access.
- [x] Live USB mode keeps the full dashboard for every visitor: it has no data
      partition or device secrets, and it exists for installation diagnostics.
- [x] Handler tests cover LAN, unknown-peer, loopback and Live USB access, and
      the exact fields in `/api/status`. 112 host tests and Clippy pass.
- [x] `scripts/install-test-iso.sh` used `/api/state` through Traefik for
      readiness, `persistent` and `tailscale_ip`. Readiness now uses
      `/api/status`, the other two read `/api/state` from inside the guest over
      loopback, and new checks require a LAN 404 and no Tailscale address on
      the landing page. `scripts/smoke-test-iso.sh` uses `/api/status` and
      requires `/api/state` to be hidden unless the image is in Live mode.
- [ ] Pass the BIOS and UEFI ISO suites in CI.

**Acceptance:** from another LAN machine, `curl http://<appliance>/` shows no
telemetry and `curl http://<appliance>/api/state` returns 404. The Tailscale
console still signs in and shows telemetry.

**Behaviour change:** a stack that fails at boot leaves port 8090 open to the
LAN for diagnosis. LAN visitors now see only `Needs attention` there; the
detail is available over SSH or a tunnel.

---

## Step 2 — One identity for files, Git and the console

### 2a. Connect Shared Folders on the existing appliance (operations only)

Standalone Office support shipped in `9fa1171` (2026-12-10), after the
appliance's `0.1.0-dev.124`.

- [x] Update the appliance with `sudo smolofis-update apply --channel nightly`.
      On 2026-12-21 it backed up (`20261221T055716Z`), booted `0.1.0-dev.154`
      on `system-b`, reached ready in about 80 seconds and promoted the slot.
      The hand-installed GitHub Actions runner survived.

- [x] Follow [Standalone Office permissions](admin-production-setup.md#standalone-office-permissions)
      by hand: on 2026-12-21 the two `office-permissions.conf` drop-ins were
      copied under `/etc/systemd/system/<unit>.d/` and both units restarted.
      The journal was already initialized. The helper's inventory returned the
      Office share with a single shared account, `office`.
- [ ] Replace that hand install with the persistent opt-in. The root
      filesystem's writable layer is a tmpfs (`upperdir=/run/live/overlay/rw`),
      so the copied drop-ins disappear at the next reboot or update. Once a
      nightly ships the `smolofis-opt-ins` generator (formerly
      `smolofis-office-permissions`), update and run
      `sudo install -o root -g root -m 0600 /dev/null /etc/smolofis/office-permissions`,
      then reload systemd and restart both units.
- [ ] Turn on People account changes so staff accounts can be created in the
      console: once a nightly ships the `directory-writes` opt-in, run
      `sudo install -o root -g root -m 0600 /dev/null /etc/smolofis/directory-writes`,
      reload systemd, restart both units, and create the first staff account
      at `/console/people`. These accounts reach Office only after 2c.
- [ ] Confirm that `/console/shares` lists `office` and `public` with their
      accounts, and that a write-access change is visible from a Windows or
      macOS client after it reconnects.
- [x] Remove `/etc/smolofis/directory-tls/._ca.pem` and `._cert.pem` (macOS
      AppleDouble metadata; removed 2026-12-21).

This makes the console useful now. It does not remove the second password.

### 2b. Decide the single identity model

**Decided 2026-12-21 (D1): option A, personal directory accounts.** Recorded
as ADR 037 in the founder's decision log. The shared `office` login does not
continue after cutover, and the standalone container stays stopped as the
rollback path until the migration is accepted.

| Option | What it means | Cost |
|---|---|---|
| **A. Directory-backed file service (chosen)** | Replace the standalone container with a Samba domain-member container on the same address (`192.168.1.17`), joined to the appliance directory. People and groups in the console control file access. One password for SMB, Gitea and the console. | Account migration and one maintenance window. Uses the member backend in `src-dashboard/src/shares.rs` and `scripts/shares/member.py`, which M0–M4 already validated on Windows and macOS. |
| B. Standalone only | Keep the standalone password database as the source of truth and teach the console to authenticate against it. | Drops Gitea directory login, offboarding and the M0–M6 identity work. Two code paths stay. |

The appliance's Office share has a single shared account (`office`), so
migration means issuing personal accounts rather than mapping existing ones.

Option A matches the validated topology. Standalone mode is the exception that
only this appliance uses.

### 2c. Migrate to the directory-backed file service

- [x] Package the member as a container on the appliance (`docs/office-files.md`):
      host network, bound to the standalone address only, with the standalone
      share folders mounted so UNC addresses do not change. Proven across a
      signed update and a rollback in the BIOS and UEFI install tests, and
      with the native macOS client in the lab.
- [x] `smolofis-admin office-migrate plan`, a read-only proposal from the
      standalone `smb.conf`.
- [x] `smolofis-admin office-migrate prepare|cutover|rollback`, each a dry run
      without `--confirm`. The appliance's only standalone account is the
      shared `office` login, so the migration does not create personal
      accounts: prepare creates and approves the share groups, stages the
      configuration and joins; people get accounts and group membership in
      People; cutover backs up, grants the groups on existing files, stops the
      standalone container and starts the member, rolling back on failure.
      Proven in `scripts/dev/office-migrate-lab.sh`.
- [ ] Point `/etc/smolofis/shared-folders-ssh.json` at the member's local SSH
      endpoint and pin its host key, using the existing pinned-SSH transport,
      so Shared Folders manages the member. Keep the worker's cgroup network
      restriction proven in M4. Deferred on 2026-12-22 until staff need to
      create new shared folders from the console: Office and Public access is
      managed through People group membership after cutover.
- [x] Until then, Shared Folders shows the member's own configuration
      (`/etc/smolofis/office-files/connection.json`, rendered on every member
      start): each folder, the people who can edit or view it by name, guest
      reads, and the Windows and macOS addresses, with a link to People for
      changes. It applies whenever the console does not manage folders
      (`SMOLOFIS_SHARE_WRITES` and standalone Office mode are off).
- [x] Cutover hands the console over: it removes the `office-permissions`
      marker, writes `/etc/smolofis/office-groups.json` so People shows
      per-person Office access, and restarts the worker and console. Rollback
      restores both. Proven in `scripts/dev/office-migrate-lab.sh`; the People
      lifecycle install check reads the groups from that file.
- [ ] Native Windows check against the member (needs a Windows machine).
- [ ] Run the migration on the appliance: prepare, add people, cut over in a
      maintenance window.
- [ ] Hand each person a one-time password through the console's account reset
      (no new code).

**Acceptance:** one password opens the `office` share, Gitea and the console.
Existing `\\192.168.1.17\office` and `smb://192.168.1.17/office` addresses
work unchanged. Offboarding a person ends their live SMB session. Rolling back
restores the standalone accounts.

### 2d. Gitea signs in through the directory

Observed on 2026-12-22: the appliance's Gitea has one account, the local
administrator `smolofis` (`admin@smolofis.local`, no two-factor
authentication), and `gitea admin auth list` shows no sign-in sources.
Directory accounts cannot sign in to Gitea, so the acceptance above (one
password for files, Gitea and the console) cannot pass yet. The M0 lab proved
the method: an LDAPS source verified against the directory CA
(`scripts/dev/identity/vm/configure-gitea.py`).

- [ ] Rotate the initial `smolofis` password, which was exposed on
      2026-12-21, and enable two-factor authentication. Keep `smolofis` as the
      local break-glass administrator. Remove `GITEA_ADMIN_PASSWORD` from
      `/etc/smolofis/admin.env` once the new password is stored elsewhere.
- [ ] Add `smolofis-admin gitea-directory {plan|apply --confirm}`. It adds one
      LDAPS source pointing at the appliance directory
      (`<hostname>.<dns_domain>:636`, from `directory-plan.json`). It binds
      with a dedicated read-only account, not the console reader, so either
      can be rotated alone. The user filter admits enabled members of an
      application access group (`SmolOfis Gitea Users`). No directory group
      grants Gitea administrator rights.
- [ ] Make the directory CA trust survive container recreation: bind-mount
      `/etc/smolofis/directory-tls/ca.pem` into the Gitea container through the
      stack definition. Running `update-ca-certificates` inside the container
      is lost when the container is recreated.
- [ ] Extend the install test: a directory user in the access group signs in
      to Gitea without administrator rights; a user outside the group and a
      disabled user are refused; the source still works after a signed update.

**Acceptance:** a person signs in to Gitea with their directory password, a
disabled directory account cannot sign in, and the local administrator
remains available with two-factor authentication.

---

## Step 3 — The console on the LAN over HTTPS

### 3a. Accept more than one origin

- [x] The auth configuration takes `origins: [..]` and still reads the legacy
      `origin` string as a one-element list
      ([admin sign-in](admin-sign-in.md)). Done 2026-12-22.
- [x] The Host check accepts any configured origin's host. A form's Origin must
      be the origin of the host it was sent to, so one console address cannot
      submit to another. Cookies stay `Secure; HttpOnly; SameSite=Strict`, and
      HTTP and HTTPS origins cannot be mixed.
- [x] Enrollment: no new state version is needed. Enrollment already binds the
      SHA-256 digest of the whole configuration file, so changing the origin
      list requires `smolofis-admin console-enroll` again, and an existing
      enrollment stays valid until the file changes.
- [x] The private Tailscale transport and the setup check use the single origin
      under `ts.net`. A list with no `ts.net` origin, or more than one, is
      refused for the private transport.
- [ ] The LAN entries (`https://smolofis.local` and `https://<LAN IPv4>`)
      are only useful once 3b routes them to the backend and 3c gives them a
      trusted certificate. Until then, keep the appliance on its single
      `ts.net` origin.

### 3b. Reach the backend from Traefik

- [x] A persistent opt-in, `/etc/smolofis/console-lan` (`smolofis-admin
      console-lan enable|disable|status`), makes `--private-console` listen on
      `0.0.0.0:8091` instead of loopback, with the same authentication and
      enrollment requirements. One backend serves Tailscale Serve and
      Traefik, so there is no separate `--office-console` mode to keep in step.
- [x] `smolofis-console-firewall.service` drops port 8091 on every interface
      except `lo`, `docker0` and `br-*`, in its own nftables table, at every
      boot before the network. The backend unit requires it, so systemd will
      not start the backend without the rule. (The panel runs unprivileged
      and cannot inspect nftables itself.)
- [x] The Traefik route ships in the image and `smolofis-firstboot` installs
      it while the marker exists: unclaimed HTTPS hosts go to
      `http://host.docker.internal:8091` at the lowest priority, and HTTP
      `/console` and `/auth` redirect to HTTPS. No LAN address is written into
      Traefik; the backend's Host check against `origins` decides.
      See [private access](admin-private-access.md#console-on-the-office-network-opt-in).
- [x] The install test proves the route through Traefik, the redirect, and
      that port 8091 stays closed to a LAN client, with a stand-in listener.
      With the route installed, an app's own Host rule still wins over the
      catch-all, and Gitea (`:3000`) and Coolify (`:8000`) still answer on
      their own ports, which do not go through Traefik.
- [x] The installed-image People check signs in to the real enrolled console
      over LAN HTTPS: `origins` lists the `ts.net` origin and
      `https://smolofis.local`, `console-lan` and the device web CA are on,
      and the request goes through Traefik on 443 trusting only the web CA. A
      form from the tailnet origin and the LAN IP address (certified, but not
      in `origins`) are refused. The setup check that `console-autostart` runs
      accepts LAN origins beside the single `ts.net` origin (unit test).

### 3c. A device web CA

The directory CA cannot issue certificates on the device, and LAN web trust
should be a separate scope anyway.

- [x] `smolofis-admin web-ca init` creates an ECDSA P-256 CA in
      `/var/lib/smolofis/web-ca/` (root, `0700`), valid 10 years, and issues
      the first certificate. Its critical X.509 **Name Constraints** permit
      only `smolofis.local`, `<hostname>.local` and the private IPv4 ranges
      `10.0.0.0/8`, `172.16.0.0/12` and `192.168.0.0/16`, so a copied CA key
      cannot sign certificates for any public site. The private ranges stand
      in for "its LAN addresses": they are fixed at init, and DHCP can move
      the appliance without making the CA useless.
- [x] `smolofis-admin web-ca issue` issues a 397-day certificate for those
      names and the current LAN addresses, writes it to
      `coolify/proxy/certs/`, and registers it in its own Traefik file,
      `dynamic/smolofis-console-tls.yaml`, as the default certificate.
      Browsers send no server name for `https://<IP>`, so only the default
      certificate can answer them. The file records the serial, so Traefik
      reloads on every reissue.
- [x] `smolofis-web-cert.timer` (at boot and daily) runs `web-ca renew`. It
      reissues when the certificate expires within 30 days or the LAN
      addresses changed.
- [x] `GET /trust` on HTTP serves the CA certificate, a `.mobileconfig`
      profile, installation steps for Windows, macOS, iOS, Android, ChromeOS
      and Firefox, and the CA's SHA-256 fingerprint.
- [x] The same fingerprint appears in `sudo smolofis-admin show`, in `web-ca
      status`, and on the tty1 login banner (`/etc/issue.d`, rewritten at
      boot).
- [x] HSTS stays off while Gitea and Coolify are still plain HTTP on the same
      host (see [private access](admin-private-access.md)).
- [x] Name constraints were checked with OpenSSL 3.5: a certificate for
      `example.com` or `8.8.8.8` signed with the real CA key fails
      verification. The install test checks, after the signed update, that
      the route verifies by name and by LAN address with only the CA as
      trust anchor, and that `/trust` serves the same certificate and
      fingerprint.
- [ ] Install the CA on real Windows, macOS, iOS and Android devices and sign
      in to the console over LAN HTTPS.

### 3d. Recovery sign-in when the directory is down

- [ ] Add `smolofis-admin console-recovery-code`. Root generates a single-use
      code, valid for 24 hours, stored as an Argon2id hash in
      `/etc/smolofis/panel-recovery.json` (root:smolofis-panel, `0640`).
- [ ] `/auth/recovery` accepts the code once and creates a session limited to
      Service Health, backup status, directory status and the copyable
      diagnostics. People, Shared Folders and every write operation return
      403. Sign-in and every request are written to the audit log.
- [ ] The local `console-lock` locks recovery sessions too.

**Acceptance:** Windows 11, macOS, iPhone and Android trust the CA from
`/trust` and open `https://smolofis.local/console` without a warning. The
tailnet URL still works with the same session rules. With
`smolofis-directory.service` stopped, a recovery code signs in, the People
page returns 403, and the code fails on second use.

---

## Step 4 — Staff self-service

Setup: [staff self-service](admin-sign-in.md#staff-self-service).

- [x] `Directory::authorized` in `src-dashboard/src/directory.rs` returns a
      role: `Admin` for the administrator group, `Member` for the optional
      `directory.member_group_dn` group (`SmolOfis Staff` by convention),
      otherwise denied. It is its own group rather than the planned
      `SmolOfis Gitea Users`, so opening `/me` and using Gitea stay separate
      decisions. Without the setting, only administrators sign in. Only an
      administrator can enroll the device.
- [x] Members land on `/me`. Every other protected path, including
      `/console/*`, `/api/state` and `/api/operations/*`, returns 403 for
      them; `/` redirects to `/me`.
- [x] **Change password:** the member binds over LDAPS with their current
      password and performs the self-service `unicodePwd` delete-and-add
      change. No worker privilege is involved. Show the domain's password
      length and complexity rules, read from the directory. After success,
      revoke the member's other panel sessions and tell them to reconnect
      mapped drives. The directory already runs with
      `old password allowed period=0`.
- [x] **My folders:** the file service's shares filtered to the member's
      groups by name (`connection.json` names groups, not SIDs), nested
      groups included, showing Windows and macOS addresses, copy buttons and step-by-step
      connection instructions.
- [x] **My apps:** a launcher for Gitea. It follows the address the page was
      opened at: `http://<address>:3000` by IP, the custom domain's URL there.
- [ ] After step 6, launchers for the catalog apps the member's groups can use.
- [x] Throttle password changes per account with the existing login limiter.
- [x] Checked against a real Samba AD in the isolated lab (`identity-lab.sh
      panel-staff`): roles, rules, minimum password age, the change itself,
      session revocation, and the old password refused.
- [ ] Check the acceptance below on the appliance, with SMB and Gitea.

**Acceptance:** a member cannot open an administrator page or call an
operation. A member changes their password; the old password is refused by
SMB, Gitea and the console, and the new one works everywhere.

---

## Step 5 — First-run wizard in the browser

Today first-run means SSH, an expired password, then `smolofis-admin
provision`, `directory-prepare`, `console-enroll` and
`smolofis-tailscale up`.

- [ ] At first boot of an installed system, generate an 8-character setup code.
      Show it on tty1 and through `sudo smolofis-admin setup-code`. A visitor
      without the code cannot claim the appliance.
- [ ] While `/etc/smolofis/setup-complete` is absent, the panel serves
      `/setup` over HTTPS with the web CA (step 3c). The page shows the CA
      fingerprint to compare with the screen and links to `/trust`.
- [ ] Add typed admin worker operations `setup-timezone`, `setup-directory`,
      `setup-first-admin`, `setup-share`, `setup-backup-target` and
      `setup-tailscale`. The worker accepts them only while setup is
      incomplete and the setup code matches.
- [ ] Wizard pages, in order:
      1. Setup code.
      2. Office name and time zone.
      3. First administrator. Prepares the directory, creates the account in
         the administrator group and enrolls it on this device.
      4. Optional: first shared folder and staff accounts.
      5. Optional: off-site backup target (`/etc/smolofis/backup.env`) and its
         public key.
      6. Optional: Tailscale login, showing its approval link.
      7. Done. Download a recovery code and the CA certificate.
- [ ] Existing appliances with valid enrollment, like `smolofis`, are marked
      complete on upgrade and never show the wizard.

**Acceptance:** `scripts/install-test-iso.sh` completes setup on a fresh BIOS
and UEFI install through the wizard's HTTP endpoints only, without SSH, and
then signs in to `/console`. A wrong setup code is refused and throttled.

---

## Step 6 — Office app catalog

Coolify stays the tool for developer deployments. The catalog gives office
staff one-click apps.

**Decision needed (D2): where catalog apps run.** Recommended: deploy through
Coolify's API. It already owns Traefik routing, and the nightly backup already
includes deployed apps' volumes. The alternative is plain Compose projects
under `/var/lib/smolofis/apps/<id>`, which would need their own routing and
backup code.

**Decision needed (D3): how apps are addressed.** mDNS cannot resolve
`app.smolofis.local`. For offices with an owned domain, see
[optional custom LAN-only domain](custom-domain.md) (`<app>.<base_domain>` with
local split-horizon DNS and Cloudflare DNS-01 wildcard TLS or offline
`web-ca`). Otherwise, publish `<app>.office.smolofis.internal` records in the
appliance directory's DNS, which works when DHCP hands out the appliance as DNS
server, and fall back to a fixed port per app. The web CA
issues the certificates; extend its name constraints to
`office.smolofis.internal`.

- [ ] Define the catalog format: a Compose file plus an `x-smolofis` block with
      `title`, `tagline`, `icon`, `category`, `main_port`, `data_volumes` and a
      typed settings form (`text`, `password`, `email`, `select`). The block
      follows the shape of CasaOS's `x-casaos` metadata (Apache-2.0); credit
      the source in `NOTICE`.
- [ ] Ship the catalog inside the signed image under `/usr/share/smolofis/apps`.
      Pin every image by digest. Catalog updates arrive with signed appliance
      updates, never by pulling `latest`.
- [ ] Initial catalog:
      1. Wireless printing (`scripts/wireless-print`)
      2. Vaultwarden
      3. Paperless-ngx
      4. Uptime Kuma
      5. Stirling-PDF
- [ ] Console **Apps** page (administrators): install, open, stop, uninstall
      with or without data, and grant access to directory groups. Every action
      goes through the worker and the operation journal.
- [ ] Apps that support LDAP get directory login preconfigured. The others show
      that they keep their own accounts.

**Acceptance:** an administrator installs Vaultwarden from the console. A member
with the granted group opens it from `/me` over trusted HTTPS. It appears in the
next nightly backup and comes back after a restore onto a freshly installed
appliance.

---

## Follow-ups on the existing appliance

- [ ] Change the initial Gitea and Coolify passwords if they were never changed
      in the apps. They were exposed in a review session on 2026-12-21.
- [ ] Make the GitHub Actions runner a supported add-on. Its system unit in
      `/etc/systemd/system` is lost at every reboot (the root overlay's writable
      layer is a tmpfs). It comes back only because the user unit
      `~/.config/systemd/user/sync-runner-ensure.service` runs
      `/home/smolofis/bin/bootstrap-devtools.sh` at boot (lingering is enabled), which also reinstalls
      development tools from the network on each boot.
- [ ] Add `cyrus` to `SmolOfis Console Administrators` if that account should
      administer the appliance, instead of sharing `console-admin`.

## Open decisions

| ID | Question | Recommendation |
|---|---|---|
| D1 | One identity: directory-backed file service or standalone only | **Decided 2026-12-21:** directory-backed (option A) |
| D2 | Where catalog apps run | Coolify API |
| D3 | How apps are addressed on the LAN | Directory DNS names with a per-app port fallback |
