# SmolOfis

**A self-hosted office and DevOps appliance for small teams.** Flash one ISO
onto a spare x86 machine (a mini-PC, a NUC, a retired desktop) and it becomes
your team's Git server, CI runner and deployment platform. It updates itself
safely and backs itself up every night.

![SmolOfis dashboard: host telemetry and core service status](docs/dashboard.webp)

## What you get

- **Git and CI:** [Gitea](https://about.gitea.com) with a Gitea Actions runner
  already registered. Workflows use the GitHub Actions syntax.
- **Deployments:** [Coolify](https://coolify.io) for apps, databases and
  branch-based builds, behind a Traefik reverse proxy.
- **A status page on your network:** `http://smolofis.local` shows service
  health and links to the apps. It shows no host details.
- **Safe updates:** signed A/B system updates. The new version boots once and
  only becomes active when the stack reports ready; otherwise the appliance
  returns to the previous version by itself.
- **Backups:** nightly archives of Gitea, Coolify, deployed apps' volumes and
  the device's secrets, with optional copies to another machine.
- **Remote access:** [Tailscale](https://tailscale.com) built in, with no open
  router ports.
- **Office identity and files (preview):** a built-in directory (Samba AD) for
  staff accounts, a signed-in admin console, and office file shares. See
  [Office features](#office-features-preview).

Under the hood: a minimal Debian 13 ("trixie") image with an immutable system
partition, a persistent data partition, and a control panel written in Rust
(`axum`, `askama`).

## Project status

SmolOfis is alpha software and a personal project, built in the open. Use
nightly builds on a network you trust, and expect configuration to change
between versions.

**Verified on a physical machine:** installing from USB, booting from disk,
Gitea, a Gitea Actions job on the bundled runner, Tailscale access, and a
signed A/B update that kept every container, the runner and the console
running.

**Verified in CI on every change** (UEFI and legacy BIOS virtual machines): USB
install and boot, Traefik routing, Coolify's SSH access, runner registration,
backup and restore, USB upgrades, signed A/B updates and automatic rollback.

**Not verified yet:** a real Coolify deployment, and the office features on
production hardware.

## Requirements

- **CPU:** x86-64. An Intel N100-class mini-PC is the target.
- **Memory:** 4 GiB minimum, 8 GiB recommended.
- **Storage:** an internal SSD of 32 GiB or more (128 GiB or more for real
  use). The system takes about 8.5 GiB; the rest holds your data.
- **Network:** wired Ethernet with DHCP. Wi-Fi is not configured.
- **Firmware:** UEFI or legacy BIOS, with **Secure Boot off** (the bootloader
  is not signed). Set **Restore on AC Power Loss** to **Power On** so the
  appliance comes back after an outage.

## Install

1. Download the latest ISO from the
   [nightly release](https://github.com/jcyrus/smolofis/releases/tag/nightly)
   and check it against its `.sha256` file.
2. Flash it to a USB stick (for example with balenaEtcher or `dd`).
3. Boot the machine from the stick and choose **SmolOfis Appliance**. The live
   image serves the panel at `http://smolofis.local:8090` and shows
   `LIVE MODE`; Gitea and Coolify start only after installing.
4. With a screen attached, the installer opens by itself: choose the disk,
   confirm, and choose a password. Without a screen, sign in over SSH and run
   `sudo smolofis-install`.
5. Reboot and remove the USB stick. The final screen shows the appliance's
   address.

For automated provisioning:

```bash
sudo smolofis-install --disk /dev/nvme0n1 --yes
```

## First sign-in

- **Console and SSH:** user `smolofis`, password `smolofis`. It has expired,
  so you choose a new one at first sign-in; it persists on the installed disk.
  The account has passwordless `sudo`.
- **Gitea and Coolify:** each device generates its own administrator logins and
  claims both apps before the network can reach them. Registration is closed.
  Print the logins with:

  ```bash
  sudo smolofis-admin show
  ```

  Change both passwords in the apps after you first sign in.

## Addresses and ports

| What | Address |
|---|---|
| Status page | `http://smolofis.local` (port 80) |
| Gitea (web and API) | `http://smolofis.local:3000` |
| Git over SSH | port `2222` |
| Coolify | `http://smolofis.local:8000` |
| Your apps | ports 80 and 443 through Traefik, on a domain that resolves to the appliance |
| SSH | `ssh smolofis@smolofis.local` (port 22) |

- `smolofis.local` works only on the same network, because mDNS does not cross
  routers. From another subnet, use the IP address shown on the console, and
  reserve it in your router.
- An app needs a real DNS name or an address such as `<app>.<ip>.sslip.io`.
  mDNS cannot resolve subdomains like `app.smolofis.local`.
- The full dashboard with host telemetry is shown only on the live USB image,
  to signed-in console administrators, and to the appliance itself. To see it
  from your computer, open an SSH tunnel and browse to `http://127.0.0.1:8090`:

  ```bash
  ssh -L 8090:127.0.0.1:8090 smolofis@smolofis.local
  ```

- Monitoring can poll `/api/status` (boot phase and service health) or
  `/healthz` (liveness).

## Remote access with Tailscale

```bash
sudo smolofis-tailscale up
```

Approve the node at the printed URL. You can then reach the appliance at its
Tailscale address from anywhere on your tailnet, including SSH with Tailscale
SSH. For headless setup, put a pre-authorized key in
`/etc/smolofis/tailscale.env` (`TAILSCALE_AUTHKEY=tskey-auth-...`) and the
appliance joins on boot. Tailscale state survives reboots and updates.

## Updates

```bash
smolofis-update check          # compare with the latest release
sudo smolofis-update apply     # verify, back up, install, reboot
smolofis-update status         # version, booted slot and active slot
```

Add `--channel nightly` to follow `main`. Updates must be signed by the release
key, and only newer versions are accepted.

A rollback restores the system, not your data. If Gitea or Coolify migrated
their databases before a failure, restore the backup that `apply` took with
`sudo smolofis-backup restore <name> --yes`.

Offline, boot a newer ISO from USB and run
`sudo smolofis-install --upgrade --disk /dev/nvme0n1`. This keeps your data,
password and SSH keys, but has no automatic rollback, so take a backup first.

The system partition is replaced on every update, and changes outside the data
partition do not survive a reboot. Put local stack changes in
`/etc/smolofis/docker-compose.override.yml`.

## Backups

A nightly job (around 03:00 in the appliance's time zone) archives Gitea,
Coolify, deployed apps' Docker volumes and the device's secrets to
`/var/lib/smolofis/backups`, and keeps the last 7. Gitea and running apps stop
briefly while it runs. Set the time zone with
`sudo smolofis-admin timezone Asia/Ho_Chi_Minh`; otherwise the job runs at
03:00 UTC.

```bash
sudo smolofis-backup run                  # back up now
sudo smolofis-backup list                 # show backups
sudo smolofis-backup restore <name> --yes
```

Backups live on the same disk, so keep a copy elsewhere:

```bash
echo 'BACKUP_REMOTE=user@host:/path' | sudo tee /etc/smolofis/backup.env
sudo smolofis-backup push-key   # authorize this key on the target
sudo smolofis-backup push       # copy now; nightly backups then copy automatically
```

Backups contain secrets, so only send them somewhere you trust. The office
directory and file shares have their own backup and recovery procedures; see
[office recovery](docs/office-recovery.md) and
[directory recovery](docs/directory-bootstrap.md#restore-the-local-directory).

## Office features (preview)

These are opt-in. None of them is enabled on a fresh install.

- **Office directory:** a native Samba AD directory on the appliance, so each
  person has one account. See [directory bootstrap](docs/directory-bootstrap.md).
- **Admin console:** a signed-in console for administrators in a directory
  group, bound to the device by local enrollment and published privately over
  Tailscale HTTPS. See [production console setup](docs/admin-production-setup.md),
  [sign-in](docs/admin-sign-in.md), [enrollment](docs/admin-enrollment.md) and
  [private access](docs/admin-private-access.md).
- **File shares:** SMB shares for Windows and macOS, with access managed per
  person and group.

Work in progress, in order: the console on the office network over HTTPS, Gitea
sign-in with directory accounts, and moving file shares to directory accounts.
The [office access plan](docs/office-access-plan.md) tracks it.

## Troubleshooting

`sudo smolofis-support` writes a bundle of logs and system state to
`/var/lib/smolofis`. It leaves out files that hold secrets, but read it before
sharing: logs can name hosts and users.

## Development

```bash
# Panel: run, test and lint
cargo run --locked --manifest-path src-dashboard/Cargo.toml
cargo test --locked --manifest-path src-dashboard/Cargo.toml
cargo clippy --locked --manifest-path src-dashboard/Cargo.toml --all-targets -- -D warnings

# ISO (as root on a Debian or Ubuntu host; Docker for --precache-images)
sudo scripts/build-image.sh --binary path/to/smolofis-panel --precache-images
```

The panel listens on port 8090 on all interfaces by default; set
`SMOLOFIS_BIND=127.0.0.1:8090` to keep it local. CI builds the ISO, boots it
in QEMU, and runs the full install, upgrade and rollback test
(`scripts/install-test-iso.sh`) on UEFI and BIOS before any release is
published.

## Contributing

Issues and discussions are welcome, especially about boot and update
robustness, the office features, and hardware reports. Tell us which machine
you ran SmolOfis on and what worked.

Licensed under the [MIT License](LICENSE).
