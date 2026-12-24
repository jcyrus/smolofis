#!/usr/bin/env bash
#
# install-test-iso.sh — prove a SmolOfis ISO installs and survives reboots.
#
# Unlike smoke-test-iso.sh, this boots through the firmware and GRUB exactly as
# hardware does, then drives the appliance over SSH:
#
#   1. boot the ISO, change the expired default password, run smolofis-install
#   2. boot the disk with the ISO removed, change the password again
#   3. reboot, then assert the password and SSH host key both persisted, and
#      that Coolify, the Gitea runner, Traefik routing and backups all work
#   4. boot the ISO again and run smolofis-install --upgrade
#   5. boot the disk and assert that the upgrade kept the data
#   6. apply a signed A/B update, then prove rollback from a corrupted slot
#
# Usage:
#   scripts/install-test-iso.sh --iso dist/smolofis-<ver>-amd64.iso [options]
#
# Options:
#   --iso PATH        ISO image to test              (required)
#   --base-iso PATH   install this first, then upgrade to --iso
#   --firmware NAME   uefi or bios                   (default: uefi)
#   --timeout N       seconds to wait for each boot  (default: 600)
#   --mem N           guest RAM in MiB               (default: 6144)
#   --smp N           guest vCPUs                    (default: 2)
#   --ssh-port N      host port for guest :22        (default: 2223)
#   --panel-port N    host port for guest :8090      (default: 8651)
#   --proxy-port N    host port for guest :80        (default: 8653)

set -euo pipefail

ISO=""
BASE_ISO=""
FIRMWARE="uefi"
TIMEOUT=600
MEM=6144
SMP=2
SSH_PORT=2223
PANEL_PORT=8651
PROXY_PORT=8653
# Plays a LAN client trying the console backend directly.
CONSOLE_PORT=8654
WORK="$(mktemp -d)"
DISK="${WORK}/disk.raw"
SERIAL_LOG="${WORK}/serial.log"
QEMU_PID=""

readonly DEFAULT_PASSWORD="smolofis"
readonly LIVE_PASSWORD="live-test-pw-41c7"
readonly FINAL_PASSWORD="final-test-pw-93ae"

log() { printf '\033[1;32m[install-test]\033[0m %s\n' "$*"; }
die() { printf '\033[1;31m[install-test] ERROR:\033[0m %s\n' "$*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    --iso)        ISO="$2"; shift 2 ;;
    --base-iso)   BASE_ISO="$2"; shift 2 ;;
    --firmware)   FIRMWARE="$2"; shift 2 ;;
    --timeout)    TIMEOUT="$2"; shift 2 ;;
    --mem)        MEM="$2"; shift 2 ;;
    --smp)        SMP="$2"; shift 2 ;;
    --ssh-port)   SSH_PORT="$2"; shift 2 ;;
    --panel-port) PANEL_PORT="$2"; shift 2 ;;
    --proxy-port) PROXY_PORT="$2"; shift 2 ;;
    -h|--help) sed -n '2,29p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) die "unknown argument: $1 (see --help)" ;;
  esac
done

[[ -n "$ISO" ]] || die "--iso is required"
[[ -f "$ISO" ]] || die "ISO not found: $ISO"
[[ "$FIRMWARE" == "uefi" || "$FIRMWARE" == "bios" ]] || die "--firmware must be uefi or bios"
repo_dir="$(cd "$(dirname "$0")/.." && pwd)"
for tool in docker qemu-system-x86_64 qemu-img expect sshpass ssh scp ssh-keyscan ssh-keygen sha256sum curl; do
  command -v "$tool" >/dev/null 2>&1 || die "missing required tool: $tool"
done

FIRMWARE_ARGS=()
if [[ "$FIRMWARE" == "uefi" ]]; then
  OVMF_CODE=""
  for candidate in /usr/share/OVMF/OVMF_CODE_4M.fd /usr/share/OVMF/OVMF_CODE.fd; do
    if [[ -f "$candidate" ]]; then
      OVMF_CODE="$candidate"
      break
    fi
  done
  [[ -n "$OVMF_CODE" ]] || die "OVMF firmware not found (apt-get install ovmf)"
  cp "${OVMF_CODE/CODE/VARS}" "${WORK}/ovmf-vars.fd"
  FIRMWARE_ARGS=(
    -drive "if=pflash,format=raw,readonly=on,file=${OVMF_CODE}"
    -drive "if=pflash,format=raw,file=${WORK}/ovmf-vars.fd"
  )
fi

# shellcheck disable=SC2054  # commas are part of QEMU's option syntax
ACCEL=(-machine q35,accel=tcg -cpu max)
if [[ -e /dev/kvm && -r /dev/kvm && -w /dev/kvm ]]; then
  # shellcheck disable=SC2054
  ACCEL=(-machine q35,accel=kvm -cpu host)
fi

stop_vm() {
  if [[ -n "$QEMU_PID" ]] && kill -0 "$QEMU_PID" 2>/dev/null; then
    kill "$QEMU_PID" 2>/dev/null || true
    wait "$QEMU_PID" 2>/dev/null || true
  fi
  QEMU_PID=""
}

cleanup() {
  stop_vm
  rm -rf "$WORK"
}
trap cleanup EXIT

REBOOT_ARGS=(-no-reboot)

# shellcheck disable=SC2054
SSH_OPTS=(
  -p "$SSH_PORT"
  -o StrictHostKeyChecking=no
  -o UserKnownHostsFile=/dev/null
  -o LogLevel=ERROR
  -o ConnectTimeout=10
  -o PreferredAuthentications=password,keyboard-interactive
)

boot_failed() {
  echo "----- last 40 lines of guest serial console -----"
  tail -n 40 "$SERIAL_LOG" 2>/dev/null || true
  echo "-------------------------------------------------"
  die "$1"
}

# boot_vm <label> [extra qemu args...]
boot_vm() {
  local label="$1"; shift
  log "booting ${label} (${FIRMWARE})"
  qemu-system-x86_64 \
    "${ACCEL[@]}" \
    "${FIRMWARE_ARGS[@]}" \
    -m "$MEM" -smp "$SMP" \
    -drive "file=${DISK},format=raw,if=none,id=disk0" \
    -device virtio-blk-pci,drive=disk0,bootindex=1 \
    "$@" \
    -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:${SSH_PORT}-:22,hostfwd=tcp:127.0.0.1:${PANEL_PORT}-:8090,hostfwd=tcp:127.0.0.1:${PROXY_PORT}-:80,hostfwd=tcp:127.0.0.1:${CONSOLE_PORT}-:8091" \
    -device virtio-net-pci,netdev=net0 \
    -display none -serial "file:${SERIAL_LOG}" -monitor none \
    "${REBOOT_ARGS[@]}" &
  QEMU_PID=$!

  local deadline=$(( SECONDS + TIMEOUT ))
  # A single key type limits unauthenticated connections while sshd comes up.
  until ssh-keyscan -T 5 -t ed25519 -p "$SSH_PORT" 127.0.0.1 2>/dev/null | grep -q .; do
    kill -0 "$QEMU_PID" 2>/dev/null || boot_failed "QEMU exited during boot: ${label}"
    (( SECONDS < deadline )) || boot_failed "timed out waiting for SSH: ${label}"
    sleep 3
  done
  log "SSH is up: ${label}"
}

host_key_fingerprint() {
  local deadline=$(( SECONDS + 90 )) key=""
  while [[ -z "$key" ]] && (( SECONDS < deadline )); do
    key="$(ssh-keyscan -T 5 -t ed25519 -p "$SSH_PORT" 127.0.0.1 2>/dev/null || true)"
    [[ -n "$key" ]] || sleep 3
  done
  ssh-keygen -lf - <<<"$key" | awk '{print $2}'
}

# expired_password_dialog <old> <new>
expired_password_dialog() {
  OLD="$1" NEW="$2" expect -f - -- "${SSH_OPTS[@]}" smolofis@127.0.0.1 <<'EOF' >/dev/null
set timeout 20
spawn ssh -tt {*}$argv
expect -re {[Pp]assword: ?$}
send "$env(OLD)\r"
expect {
  -re {[Cc]urrent.*[Pp]assword: ?$} { send "$env(OLD)\r"; exp_continue }
  -re {[Rr]etype [Nn]ew [Pp]assword: ?$} { send "$env(NEW)\r"; exp_continue }
  -re {[Nn]ew [Pp]assword: ?$} { send "$env(NEW)\r"; exp_continue }
  timeout { exit 1 }
  eof
}
EOF
}

# guest <password> <command>
# OpenSSH penalises connections that never log in, which is what ssh-keyscan does,
# and drops that source for 15 seconds or more. ssh exits 255 when that happens.
guest() {
  local rc deadline=$(( SECONDS + 90 ))
  while true; do
    rc=0
    SSHPASS="$1" sshpass -e ssh "${SSH_OPTS[@]}" smolofis@127.0.0.1 "$2" || rc=$?
    if [[ $rc -ne 255 ]] || (( SECONDS >= deadline )); then
      return "$rc"
    fi
    sleep 3
  done
}

# sshd opens before logins are allowed, so a login right after boot can be
# refused. wait_login <password>
wait_login() {
  local deadline=$(( SECONDS + 60 ))
  until guest "$1" true 2>/dev/null; do
    (( SECONDS < deadline )) || return 1
    sleep 3
  done
}

# Readiness through Traefik. A --base-iso build predates /api/status, so fall
# back to /api/state, which such builds still serve to LAN visitors.
proxy_ready() {
  local state
  state="$(curl -fsS --max-time 5 "http://127.0.0.1:${PROXY_PORT}/api/status" 2>/dev/null \
    || curl -fsS --max-time 5 "http://127.0.0.1:${PROXY_PORT}/api/state" 2>/dev/null)" || return 1
  grep -q '"phase":"ready"' <<<"$state"
}

# change_expired_password <old> <new>
change_expired_password() {
  local deadline=$(( SECONDS + 90 ))
  until guest "$2" true 2>/dev/null; do
    (( SECONDS < deadline )) || die "could not change the expired password"
    expired_password_dialog "$1" "$2" || true
    sleep 3
  done
}

# shutdown_vm <password>
shutdown_vm() {
  guest "$1" "sudo systemctl poweroff" || true
  local deadline=$(( SECONDS + 240 ))
  while kill -0 "$QEMU_PID" 2>/dev/null; do
    if (( SECONDS >= deadline )); then
      log "guest did not power off in time; stopping QEMU"
      break
    fi
    sleep 2
  done
  stop_vm
}

# An explicit boot index: on the upgrade boot, the firmware must pick the USB
# image over the installed disk.
# shellcheck disable=SC2054
ISO_ARGS=(-drive "file=${ISO},if=none,id=usb,media=cdrom,readonly=on" -device ide-cd,drive=usb,bootindex=0)

# shellcheck disable=SC2054
BASE_ISO_ARGS=(-drive "file=${BASE_ISO:-$ISO},if=none,id=usb,media=cdrom,readonly=on" -device ide-cd,drive=usb,bootindex=0)

assert_lockdown() {
  local deadline
  deadline=$(( SECONDS + 300 ))
  until guest "$FINAL_PASSWORD" "sudo nft list table inet smolofis" >/dev/null 2>&1; do
    if (( SECONDS >= deadline )); then
      diagnose_guest
      die "lockdown did not complete"
    fi
    sleep 5
  done
  if curl -fsS --max-time 5 "http://127.0.0.1:${PANEL_PORT}/healthz" >/dev/null 2>&1; then
    die "port 8090 is still reachable from the LAN"
  fi
  log "PASS  port 8090 is closed to the LAN"

  # The firewall closes first, so the accounts can land a little later.
  deadline=$(( SECONDS + 300 ))
  until guest "$FINAL_PASSWORD" "sudo sh -c '. /etc/smolofis/admin.env; curl -fsS -u \"\$SMOLOFIS_ADMIN_USER:\$GITEA_ADMIN_PASSWORD\" http://127.0.0.1:3000/api/v1/user'" 2>/dev/null \
    | grep -q '"is_admin":true'; do
    if (( SECONDS >= deadline )); then
      diagnose_guest
      die "Gitea admin login failed"
    fi
    sleep 5
  done
  log "PASS  Gitea admin account works"

  deadline=$(( SECONDS + 300 ))
  until [[ "$(guest "$FINAL_PASSWORD" "curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8000/register")" != "200" ]]; do
    if (( SECONDS >= deadline )); then
      diagnose_guest
      die "Coolify registration is still open"
    fi
    sleep 5
  done
  log "PASS  Coolify registration is closed"

  guest "$FINAL_PASSWORD" "sudo smolofis-admin show" | grep -q '^Coolify' || die "smolofis-admin show failed"
  guest "$FINAL_PASSWORD" "id smolofis-panel" | grep -qv docker || die "panel user is still in the docker group"
  log "PASS  panel has no Docker access"
}

diagnose_guest() {
  echo "----- guest diagnostics -----"
  guest "$FINAL_PASSWORD" "ls -la /data/coolify/proxy/dynamic; docker ps -a; \
    sudo journalctl -b --no-pager -n 60 -u smolofis-infrastructure -u smolofis-lockdown; \
    docker logs --tail 20 coolify-proxy" 2>&1 || true
  echo "-----------------------------"
}

qemu-img create -f raw "$DISK" 24G >/dev/null

# ---------------------------------------------------------------------------
# Stage 1 — live boot and install
# ---------------------------------------------------------------------------
boot_vm "live ISO" "${BASE_ISO_ARGS[@]}"

change_expired_password "$DEFAULT_PASSWORD" "$LIVE_PASSWORD"
wait_login "$LIVE_PASSWORD" || die "forced password change did not take effect on the live image"
log "PASS  default password is expired and must be changed"

deadline=$(( SECONDS + 60 ))
until curl -fsS --max-time 5 "http://127.0.0.1:${PANEL_PORT}/api/state" | grep -q '"phase":"live"'; do
  (( SECONDS < deadline )) || die "panel did not report live mode without a data partition"
  sleep 3
done
log "PASS  panel reports live mode on the USB image"

if guest "$LIVE_PASSWORD" "sudo smolofis-install --disk /dev/sr0 --yes" 2>/dev/null; then
  die "smolofis-install accepted a device that is not a whole disk"
fi
log "PASS  installer refuses the boot media"

live_key="$(host_key_fingerprint)"
guest "$LIVE_PASSWORD" "sudo smolofis-install --disk /dev/vda --yes" \
  || die "smolofis-install failed"
log "PASS  smolofis-install completed"

shutdown_vm "$LIVE_PASSWORD"

# ---------------------------------------------------------------------------
# Stage 2 — first boot from disk
# ---------------------------------------------------------------------------
boot_vm "installed disk (first boot)"

# A --base-iso build may predate the password carrying over.
if wait_login "$LIVE_PASSWORD"; then
  log "PASS  password chosen on the USB image carried over"
  guest "$LIVE_PASSWORD" "echo smolofis:${FINAL_PASSWORD} | sudo chpasswd" || die "could not change the password"
elif [[ -n "$BASE_ISO" ]]; then
  change_expired_password "$DEFAULT_PASSWORD" "$FINAL_PASSWORD"
else
  die "the password chosen on the USB image was not carried over"
fi
installed_key="$(host_key_fingerprint)"
[[ -n "$installed_key" ]] || die "no SSH host key on the installed disk"
[[ "$installed_key" != "$live_key" ]] || die "SSH host key was shared between boots of different identity"

deadline=$(( SECONDS + 30 ))
until guest "$FINAL_PASSWORD" "sudo test -s /etc/smolofis/identity/operator-password.hash"; do
  if (( SECONDS >= deadline )); then
    guest "$FINAL_PASSWORD" "systemctl --no-pager status smolofis-identity-save.path smolofis-identity-save.service smolofis-identity.service; \
      sudo journalctl -b --no-pager -u smolofis-identity-save.path -u smolofis-identity-save.service -u smolofis-identity.service; \
      sudo sh -c 'getent shadow smolofis | cut -d: -f3; ls -la /etc/shadow /etc/smolofis/identity; findmnt /etc/smolofis'; \
      systemd-analyze critical-chain systemd-user-sessions.service" 2>&1 || true
    die "operator password was not saved to persistent storage"
  fi
  sleep 2
done
log "PASS  operator password saved to persistent storage"

if [[ -n "$BASE_ISO" ]]; then
  guest "$FINAL_PASSWORD" "sudo install -d -m 0700 /var/lib/smolofis/ci-people && sudo install -m 0700 /usr/local/bin/smolofis-panel /var/lib/smolofis/ci-people/panel-before-upgrade" \
    || die "could not retain the older panel for journal compatibility checks"
fi

shutdown_vm "$FINAL_PASSWORD"

# ---------------------------------------------------------------------------
# Stage 3 — reboot and assert persistence
# ---------------------------------------------------------------------------
boot_vm "installed disk (second boot)"

wait_login "$FINAL_PASSWORD" || die "changed password did not survive a reboot"
log "PASS  changed password survived a reboot"

[[ "$(host_key_fingerprint)" == "$installed_key" ]] || die "SSH host key changed across a reboot"
log "PASS  SSH host key survived a reboot"


guest "$FINAL_PASSWORD" "systemctl is-active systemd-timesyncd" >/dev/null \
  || die "systemd-timesyncd is not running"
log "PASS  time sync is running"

deadline=$(( SECONDS + TIMEOUT ))
until proxy_ready; do
  (( SECONDS < deadline )) || die "stack did not reach phase=ready on the installed system"
  sleep 5
done
log "PASS  stack is ready on the installed disk"

# Telemetry is for loopback peers only; read it from inside the guest.
guest "$FINAL_PASSWORD" "curl -fsS --max-time 5 http://127.0.0.1:8090/api/state" | grep -q '"persistent":true' \
  || die "panel did not detect the data partition"
log "PASS  panel reads the data partition"

# A --base-iso build predates the LAN status page; BIOS covers this build.
if [[ -z "$BASE_ISO" ]]; then
  lan_state="$(curl -sS --max-time 5 -o /dev/null -w '%{http_code}' "http://127.0.0.1:${PROXY_PORT}/api/state" || true)"
  [[ "$lan_state" == "404" ]] || die "LAN visitors can read /api/state through Traefik (HTTP ${lan_state})"
  log "PASS  LAN visitors cannot read host telemetry"
fi

guest "$FINAL_PASSWORD" "docker inspect smolofis-gitea --format '{{.HostConfig.LogConfig.Config}}'" | grep -q 'max-size:10m' \
  || die "container log rotation is not configured"
log "PASS  container logs are rotated"

guest "$FINAL_PASSWORD" "sudo ip addr add 100.64.0.1/32 dev tailscale0" \
  || die "could not assign a test address to tailscale0"
deadline=$(( SECONDS + 30 ))
until guest "$FINAL_PASSWORD" "curl -fsS --max-time 5 http://127.0.0.1:8090/api/state" | grep -q '"tailscale_ip":"100.64.0.1"'; do
  (( SECONDS < deadline )) || die "panel did not report the tailscale0 address"
  sleep 3
done
log "PASS  panel reads the Tailscale address"

if [[ -z "$BASE_ISO" ]]; then
  if grep -q '100\.64\.0\.1' <<<"$(curl -fsS --max-time 5 "http://127.0.0.1:${PROXY_PORT}/")"; then
    die "the LAN landing page shows the Tailscale address"
  fi
  log "PASS  the LAN landing page hides the Tailscale address"
fi

# Traefik can reset a connection while it reloads routes, as it may just after
# the Tailscale address appears, so allow the same window as the app check.
deadline=$(( SECONDS + 30 ))
until curl -fsS --max-time 10 -H "Host: unclaimed.example.com" "http://127.0.0.1:${PROXY_PORT}/healthz" | grep -qx ok; do
  (( SECONDS < deadline )) || die "Traefik did not route an unclaimed host to the panel"
  sleep 2
done
log "PASS  Traefik routes port 80 to the panel"

guest "$FINAL_PASSWORD" 'docker run -d --name whoami --network coolify -l traefik.enable=true -l traefik.http.routers.whoami.entrypoints=http -l "traefik.http.routers.whoami.rule=Host(\`whoami.test\`)" traefik/whoami:v1.10' >/dev/null \
  || die "could not start the routing test app"
deadline=$(( SECONDS + 30 ))
until curl -fsS --max-time 5 -H "Host: whoami.test" "http://127.0.0.1:${PROXY_PORT}/" | grep -q '^Hostname:'; do
  (( SECONDS < deadline )) || die "Traefik did not route to an app on the coolify network"
  sleep 2
done
log "PASS  Traefik routes a Host rule to an app"

guest "$FINAL_PASSWORD" 'docker exec smolofis-coolify sh -c "ssh -i \$(ls /var/www/html/storage/app/ssh/keys/ssh_key@* | grep -v \.lock\$ | head -n 1) -o StrictHostKeyChecking=no -o BatchMode=yes root@host.docker.internal true"' \
  || die "Coolify could not reach this machine over SSH"
log "PASS  Coolify can manage this machine over SSH"

deadline=$(( SECONDS + 120 ))
until guest "$FINAL_PASSWORD" 'docker exec smolofis-gitea-runner test -s /data/.runner'; do
  (( SECONDS < deadline )) || die "Gitea runner did not register"
  sleep 5
done
log "PASS  Gitea runner registered itself"

# A --base-iso build is an older release, so its lockdown is not under test.
if [[ -z "$BASE_ISO" ]]; then
  assert_lockdown
fi

# ---------------------------------------------------------------------------
# Backup and restore
# ---------------------------------------------------------------------------
wait_coolify_migrations() {
  local deadline=$(( SECONDS + 300 )) status
  while true; do
    status="$(guest "$FINAL_PASSWORD" 'timeout 20s docker exec -w /var/www/html smolofis-coolify php artisan migrate:status --no-ansi --no-interaction' 2>&1)" || status=""
    if [[ "$status" == *Ran* && "$status" != *Pending* ]]; then
      return
    fi
    (( SECONDS < deadline )) || die "Coolify database migrations did not finish before backup"
    sleep 5
  done
}

gitea_api() {
  guest "$FINAL_PASSWORD" "sudo sh -c '. /etc/smolofis/admin.env; curl -fsS -u \"\$SMOLOFIS_ADMIN_USER:\$GITEA_ADMIN_PASSWORD\" -H content-type:application/json $1'"
}

wait_gitea() {
  local deadline=$(( SECONDS + 180 ))
  until guest "$FINAL_PASSWORD" "curl -fsS http://127.0.0.1:3000/api/healthz" >/dev/null 2>&1; do
    (( SECONDS < deadline )) || die "Gitea did not come back"
    sleep 3
  done
}

wait_coolify_migrations
gitea_api "-d {\\\"name\\\":\\\"keepme\\\"} http://127.0.0.1:3000/api/v1/user/repos" >/dev/null \
  || die "could not create the test repository"
guest "$FINAL_PASSWORD" "sudo smolofis-backup run" >/dev/null || die "backup failed"
wait_gitea
backup="$(guest "$FINAL_PASSWORD" "sudo smolofis-backup list" | tail -n 1)"
[[ -n "$backup" ]] || die "backup was not listed"
log "PASS  backup created: ${backup}"


gitea_api "-X DELETE http://127.0.0.1:3000/api/v1/repos/smolofis/keepme" >/dev/null \
  || die "could not delete the test repository"
guest "$FINAL_PASSWORD" "sudo smolofis-backup restore ${backup} --yes" >/dev/null || die "restore failed"
wait_gitea
gitea_api "http://127.0.0.1:3000/api/v1/repos/smolofis/keepme" >/dev/null \
  || die "restore did not bring the repository back"
log "PASS  restore brought a deleted repository back"

deadline=$(( SECONDS + 300 ))
until proxy_ready; do
  (( SECONDS < deadline )) || die "stack did not recover after the restore"
  sleep 5
done
log "PASS  stack recovered after the restore"

shutdown_vm "$FINAL_PASSWORD"

# ---------------------------------------------------------------------------
# Stage 4 — upgrade from the USB image
# ---------------------------------------------------------------------------
boot_vm "live ISO (upgrade)" "${ISO_ARGS[@]}"

change_expired_password "$DEFAULT_PASSWORD" "$LIVE_PASSWORD"
guest "$LIVE_PASSWORD" "grep -q '<port>8090</port>' /etc/avahi/services/smolofis-panel.service" \
  || die "the USB image does not advertise the panel on port 8090"
log "PASS  USB image advertises port 8090 over mDNS"

guest "$LIVE_PASSWORD" "systemctl is-active smolofis-installer" >/dev/null \
  || die "the guided installer did not start on the console"
log "PASS  guided installer runs on the USB image"
guest "$LIVE_PASSWORD" "sudo smolofis-install --upgrade --disk /dev/vda --yes" \
  || die "smolofis-install --upgrade failed"
log "PASS  upgrade completed from the USB image"

shutdown_vm "$LIVE_PASSWORD"

# ---------------------------------------------------------------------------
# Stage 5 — the upgraded disk kept its data
# ---------------------------------------------------------------------------
boot_vm "installed disk (after upgrade)"

wait_login "$FINAL_PASSWORD" || die "the password did not survive the upgrade"
[[ "$(host_key_fingerprint)" == "$installed_key" ]] || die "the SSH host key did not survive the upgrade"
log "PASS  password and SSH host key survived the upgrade"

wait_gitea
gitea_api "http://127.0.0.1:3000/api/v1/repos/smolofis/keepme" >/dev/null \
  || die "the repository did not survive the upgrade"
log "PASS  repository survived the upgrade"

# ---------------------------------------------------------------------------
# Stage 6 — signed A/B update and rollback
# ---------------------------------------------------------------------------
wait_ready() {
  local deadline=$(( SECONDS + TIMEOUT ))
  until proxy_ready; do
    if (( SECONDS >= deadline )); then
      diagnose_guest
      die "stack did not reach phase=ready: $1"
    fi
    sleep 5
  done
}

slot_status() { guest "$FINAL_PASSWORD" "sudo smolofis-update status" | awk -v k="$1" '$1 == k { print $2 }'; }

# sshd opens before logins are allowed, so an early read can come back empty.
booted_slot() {
  local deadline=$(( SECONDS + 60 )) slot=""
  until [[ -n "$slot" ]]; do
    (( SECONDS < deadline )) || die "could not read the booted slot"
    slot="$(slot_status booted || true)"
    [[ -n "$slot" ]] || sleep 3
  done
  echo "$slot"
}

wait_ready "before the A/B update"

# These run after the upgrade because --base-iso may predate them.
assert_lockdown

guest "$FINAL_PASSWORD" "systemctl is-active smolofis-identity-save.path" >/dev/null \
  || die "the password watcher is not running"
if guest "$FINAL_PASSWORD" "sudo journalctl -b --no-pager | grep -i 'ordering cycle'"; then
  die "systemd found an ordering cycle at boot"
fi
log "PASS  no ordering cycles at boot"

runner_labels="$(guest "$FINAL_PASSWORD" "docker inspect --format '{{range .Config.Env}}{{println .}}{{end}}' smolofis-gitea-runner | sed -n 's/^GITEA_RUNNER_LABELS=//p'")"
IFS=, read -r -a labels <<<"$runner_labels"
actions_image=""
for label in "${labels[@]}"; do
  case "$label" in
    ubuntu-latest:docker://*) actions_image="${label#ubuntu-latest:docker://}"; break ;;
  esac
done
[[ "$actions_image" =~ ^[a-zA-Z0-9][a-zA-Z0-9./:@_-]*$ ]] \
  || die "could not determine the ubuntu-latest runner image"
# Give a cold registry pull its own deadline before timing the workflow.
log "Preparing Gitea Actions image ${actions_image}"
guest "$FINAL_PASSWORD" "docker image inspect '${actions_image}' >/dev/null 2>&1 || timeout --kill-after=10s 15m docker pull '${actions_image}'" \
  || die "could not prepare Gitea Actions image ${actions_image}"

workflow="$(printf '%s\n' 'on: [push]' 'jobs:' '  check:' '    runs-on: ubuntu-latest' '    steps:' '      - uses: actions/checkout@v4' '      - run: test -f README.md' | base64 -w0)"
gitea_api "-d {\\\"name\\\":\\\"actions-test\\\",\\\"auto_init\\\":true,\\\"default_branch\\\":\\\"main\\\"} http://127.0.0.1:3000/api/v1/user/repos" >/dev/null \
  || die "could not create the Actions test repository"
gitea_api "-d {\\\"content\\\":\\\"${workflow}\\\",\\\"message\\\":\\\"add\\\",\\\"branch\\\":\\\"main\\\"} http://127.0.0.1:3000/api/v1/repos/smolofis/actions-test/contents/.gitea/workflows/check.yml" >/dev/null \
  || die "could not add the Actions test workflow"
actions_url="http://127.0.0.1:3000/api/v1/repos/smolofis/actions-test/actions"
# Allow time for a cold checkout of the upstream action under CPU emulation.
deadline=$(( SECONDS + 600 ))
while true; do
  runs="$(gitea_api "--max-time 10 ${actions_url}/runs")" || runs=""
  conclusion="$(printf '%s' "$runs" \
    | python3 -c 'import json, sys; runs = json.load(sys.stdin)["workflow_runs"]; print((runs[0].get("conclusion") or "") if runs else "")')" || conclusion=""
  [[ "$conclusion" != success ]] || break
  if [[ -n "$conclusion" ]] || (( SECONDS >= deadline )); then
    run_id="$(printf '%s' "$runs" | python3 -c 'import json, sys; runs = json.load(sys.stdin)["workflow_runs"]; print(runs[0]["id"] if runs else "")')" || run_id=""
    if [[ "$run_id" =~ ^[0-9]+$ ]]; then
      gitea_api "--max-time 10 ${actions_url}/runs/${run_id}/jobs" \
        | python3 -c 'import json, sys; jobs = json.load(sys.stdin)["jobs"]; print(json.dumps([{k: job.get(k) for k in ("id", "status", "conclusion", "steps")} for job in jobs]))' \
        || true
    fi
    guest "$FINAL_PASSWORD" "docker logs --tail 30 smolofis-gitea-runner" 2>&1 || true
    diagnose_guest
    die "the Gitea Actions job did not succeed (${conclusion:-no conclusion before deadline})"
  fi
  sleep 5
done
log "PASS  a Gitea Actions job checks out and runs"

[[ "$(guest "$FINAL_PASSWORD" "systemctl show -p RuntimeWatchdogUSec --value")" == "30s" ]] \
  || die "the runtime watchdog is not active"
guest "$FINAL_PASSWORD" "test -e /dev/watchdog0" || die "no watchdog device"
log "PASS  hang watchdog is active"

# is-enabled exits non-zero for a masked unit, so read its output instead.
suspend_state="$(guest "$FINAL_PASSWORD" "systemctl is-enabled suspend.target" || true)"
[[ "$suspend_state" == "masked" ]] || die "suspend.target is ${suspend_state:-unknown}, not masked"
log "PASS  the appliance cannot suspend"

guest "$FINAL_PASSWORD" "systemctl is-active getty@tty1.service" >/dev/null \
  || die "the installed system has no console login"
log "PASS  the installed system has a console login"
guest "$FINAL_PASSWORD" "test -n \"\$XDG_RUNTIME_DIR\" && systemctl is-active user@1000.service" >/dev/null \
  || die "the installed system has no working PAM/systemd user session"
log "PASS  the installed system has a working PAM/systemd user session"
assert_setup_check_blocked() {
  local report
  if report="$(guest "$FINAL_PASSWORD" "sudo smolofis-admin console-setup-check 2>/dev/null")"; then
    die "unconfigured production console incorrectly passed setup prerequisites"
  fi
  python3 -c 'import json,sys; r=json.load(sys.stdin); assert r["schema"] == 1 and not r["prerequisites_passed"] and not r["administration_enabled_by_check"]; checks={c["id"]:c["passed"] for c in r["checks"]}; assert len(checks)==14 and not checks["directory_configuration"] and not checks["private_transport_prerequisites"]' <<<"$report" \
    || die "setup readiness did not return the expected redacted blocked report"
  log "PASS  packaged production readiness reports missing setup without enabling administration"
}
assert_administration_disabled() {
  local preview_path
  for preview_path in /console /auth/login /assets/console.css /assets/console.js /api/console/service-health; do
    [[ "$(guest "$FINAL_PASSWORD" "curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8090${preview_path}")" == 404 ]] \
      || die "administration preview unexpectedly exposed: ${preview_path}"
  done
  guest "$FINAL_PASSWORD" "set -e
    test ! -e /etc/smolofis/console-autostart
    systemctl is-enabled --quiet smolofis-console-autostart.timer
    for unit in smolofis-console-autostart.timer smolofis-console-autostart.service \
      smolofis-directory.service smolofis-admin-worker.service \
      smolofis-console-preview.service smolofis-console-https-preview.service; do
      test \"\$(systemctl show -p LoadState --value \"\$unit\")\" = loaded
      if systemctl is-active --quiet \"\$unit\"; then exit 1; fi
    done" || die "packaged console services were missing or active without opt-in"
  log "PASS  packaged console and directory remain inactive without persistent opt-in"
}
assert_administration_disabled

assert_directory_services_masked() {
  guest "$FINAL_PASSWORD" "set -e
    for unit in samba-ad-dc smbd nmbd winbind; do
      state=\$(systemctl is-enabled \"\$unit.service\" || true)
      test \"\$state\" = masked
      if systemctl is-active --quiet \"\$unit.service\"; then exit 1; fi
    done" || die "a distribution Samba service is active or unmasked"
}

guest "$FINAL_PASSWORD" "sudo smolofis-admin timezone Asia/Ho_Chi_Minh" >/dev/null || die "could not set the time zone"
if guest "$FINAL_PASSWORD" "sudo smolofis-admin timezone Nowhere/Invalid" >/dev/null 2>&1; then
  die "an unknown time zone was accepted"
fi

guest "$FINAL_PASSWORD" "docker exec smolofis-coolify php artisan tinker --execute='echo App\\Models\\Server::find(0)->settings->wildcard_domain;'" | grep -q '\.sslip\.io' \
  || die "Coolify's wildcard domain was not set from the LAN IP"
log "PASS  Coolify builds app domains from the LAN IP"

guest "$FINAL_PASSWORD" "sudo smolofis-backup push-key | install -D -m 0600 /dev/stdin ~/.ssh/authorized_keys" \
  || die "could not authorize the backup key"
guest "$FINAL_PASSWORD" "echo BACKUP_REMOTE=smolofis@127.0.0.1:/home/smolofis/backup-copy | sudo tee /etc/smolofis/backup.env >/dev/null; mkdir -p /home/smolofis/backup-copy; sudo smolofis-backup push" >/dev/null \
  || die "smolofis-backup push failed"
guest "$FINAL_PASSWORD" "test -s /home/smolofis/backup-copy/${backup}/gitea.tar.gz; rc=\$?; sudo rm -f /etc/smolofis/backup.env; exit \$rc" \
  || die "the backup did not reach the remote"
log "PASS  backup copied off the machine"

guest "$FINAL_PASSWORD" "docker pull -q hello-world:latest >/dev/null && echo hello-world:latest | sudo tee -a /var/lib/smolofis/.images-shipped >/dev/null && sudo smolofis-admin provision >/dev/null" \
  || die "could not rerun provisioning"
if guest "$FINAL_PASSWORD" "docker image inspect hello-world:latest" >/dev/null 2>&1; then
  die "an image from an earlier version was not removed"
fi
guest "$FINAL_PASSWORD" "docker image inspect traefik/whoami:v1.10" >/dev/null 2>&1 \
  || die "pruning removed an image SmolOfis did not ship"
log "PASS  old shipped images are pruned, and other images are kept"

guest "$FINAL_PASSWORD" "docker run -d --name app-data-test --label coolify.managed=true --label com.docker.compose.project=app-data-test -v app-data-test:/data busybox:musl sh -c 'echo keep > /data/value; exec sleep 86400'" >/dev/null \
  || die "could not start the app data test container"
# Build on the test host. The appliance and shipped Docker image cache stay unchanged.
office_image=$(docker build -q --platform linux/amd64 -f "$repo_dir/scripts/shares/Office.Dockerfile" "$repo_dir/scripts/shares")
docker save "$office_image" | gzip -1 | guest "$FINAL_PASSWORD" "docker load && docker tag '$office_image' smolofis-office:ci"
guest "$FINAL_PASSWORD" "sudo install -D -m 0644 /dev/stdin /etc/smolofis/standalone-smb/smb.conf" \
  < "$repo_dir/scripts/shares/office-fixture.conf"
guest "$FINAL_PASSWORD" "sudo bash -se" <<'EOF' || die "could not provision the standalone SMB backup fixture"
config=/etc/smolofis/standalone-smb
data=/var/lib/smolofis/standalone-smb
install -d "$config" "$data"/{office,public,state}
install -d -m 0700 "$data/state/private"
chmod 1777 "$data/office"
printf 'public fixture\n' > "$data/public/access-fixture.txt"
printf 'saved-office\n' > "$data/office/saved"
printf 'saved-public\n' > "$data/public/saved"
printf 'saved-state\n' > "$data/state/saved"
chmod 0640 "$data/office/saved"
chown 15500:15500 "$data/office/saved"
python3 -c 'import os,sys; os.setxattr(sys.argv[1], "user.smolofis_test", b"saved attribute")' "$data/office/saved"
docker run -d --name smolofis-standalone-smb --network none \
    -v "$config:/config:ro" -v "$data/office:/shares/office" \
    -v "$data/public:/shares/public" -v "$data/state:/var/lib/samba" \
    smolofis-office:ci smbd -s /config/smb.conf -F --no-process-group
docker exec -i smolofis-standalone-smb bash -se <<'ACCOUNTS'
umask 077
for user in subject reader writer inherited; do
    password=$(head -c 24 /dev/urandom | base64)
    printf '%s\n%s\n' "$password" "$password" | smbpasswd -c /config/smb.conf -s -a "$user" >/dev/null
    printf 'username = %s\npassword = %s\n' "$user" "$password" > "/root/$user.auth"
done
ACCOUNTS
docker exec smolofis-standalone-smb bash /check-access read /root/{subject,reader,writer}.auth
EOF
wait_coolify_migrations
guest "$FINAL_PASSWORD" "sudo smolofis-backup run" >/dev/null || die "backup with app data failed"
wait_gitea
guest "$FINAL_PASSWORD" "docker exec app-data-test true" || die "the app was not restarted after the backup"
guest "$FINAL_PASSWORD" "docker exec app-data-test sh -c 'echo changed > /data/value'" || die "could not change app data"
app_backup="$(guest "$FINAL_PASSWORD" "sudo smolofis-backup list" | tail -n 1)"
guest "$FINAL_PASSWORD" "sudo test ! -e /var/lib/smolofis/backups/${app_backup}/directory.tar.gz" \
  || die "an unprovisioned appliance produced a directory snapshot"
guest "$FINAL_PASSWORD" "sudo bash -se -- ${app_backup}" <<'EOF' || die "corrupt standalone SMB restore changed running services or files"
source=/var/lib/smolofis/backups/$1
data=/var/lib/smolofis/standalone-smb
invalid=/var/lib/smolofis/backups/.ci-invalid-smb
test -s "$source/standalone-smb.tar.gz"
sed -i 's/write list = writer/write list = subject writer/' /etc/smolofis/standalone-smb/smb.conf
docker exec smolofis-standalone-smb smbcontrol -s /config/smb.conf smbd reload-config
docker exec smolofis-standalone-smb bash /check-access write /root/{subject,reader,writer}.auth
mkdir "$invalid"
cp "$source/gitea.tar.gz" "$invalid/"
printf 'invalid archive\n' > "$invalid/standalone-smb.tar.gz"
printf 'current version\n' > "$data/office/saved"
touch "$data/office/current-only"
before=$(docker inspect --format '{{.State.StartedAt}}' smolofis-standalone-smb smolofis-gitea)
if smolofis-backup restore .ci-invalid-smb --yes; then exit 1; fi
test "$before" = "$(docker inspect --format '{{.State.StartedAt}}' smolofis-standalone-smb smolofis-gitea)"
test "$(cat "$data/office/saved")" = 'current version'
rm -r "$invalid"
EOF
guest "$FINAL_PASSWORD" "sudo bash -se -- ${app_backup}" <<'EOF' || die "standalone SMB restore did not roll back after failed restart"
shim=$(mktemp -d)
trap 'rm -rf "$shim"' EXIT
export SMB_TEST_FAILED_START="$shim/failed"
cat > "$shim/docker" <<'WRAPPER'
#!/bin/bash
if [[ "$*" == 'start smolofis-standalone-smb' && ! -e "$SMB_TEST_FAILED_START" ]]; then
    touch "$SMB_TEST_FAILED_START"
    exit 1
fi
exec /usr/bin/docker "$@"
WRAPPER
chmod 0700 "$shim/docker"
before=$(docker inspect --format '{{.State.StartedAt}}' smolofis-gitea)
if PATH="$shim:$PATH" smolofis-backup restore "$1" --yes; then exit 1; fi
test -f "$SMB_TEST_FAILED_START"
test "$before" = "$(docker inspect --format '{{.State.StartedAt}}' smolofis-gitea)"
docker exec smolofis-standalone-smb grep -Fxq 'current version' /shares/office/saved
docker exec smolofis-standalone-smb test -f /shares/office/current-only
EOF
log "PASS  failed standalone SMB startup rolls back the files and restarts the previous container"
guest "$FINAL_PASSWORD" "sudo smolofis-backup restore ${app_backup} --yes" >/dev/null || die "restore with app data failed"
wait_gitea
guest "$FINAL_PASSWORD" "docker exec app-data-test cat /data/value" | grep -qx keep \
  || die "restore did not bring app data back"
guest "$FINAL_PASSWORD" "sudo bash -se" <<'EOF' || die "standalone SMB restore did not recover backup files or restart the container"
docker exec smolofis-standalone-smb bash /check-access read /root/{subject,reader,writer}.auth
docker exec smolofis-standalone-smb grep -Fxq saved-office /shares/office/saved
docker exec smolofis-standalone-smb grep -Fxq saved-public /shares/public/saved
docker exec smolofis-standalone-smb grep -Fxq saved-state /var/lib/samba/saved
test "$(stat -c '%u:%g:%a' /var/lib/smolofis/standalone-smb/office/saved)" = 15500:15500:640
python3 -c 'import os,sys; assert os.getxattr(sys.argv[1], "user.smolofis_test") == b"saved attribute"' /var/lib/smolofis/standalone-smb/office/saved
test ! -e /var/lib/smolofis/standalone-smb/office/current-only
docker exec smolofis-standalone-smb bash /check-access write /root/{inherited,reader,writer}.auth
EOF
log "PASS  standalone SMB restore stages corrupt input safely and restores all bind mounts and ownership"
guest "$FINAL_PASSWORD" "docker rm -f app-data-test && docker volume rm app-data-test" >/dev/null
wait_ready "after restoring app data"
log "PASS  backup and restore cover deployed apps' data"

wait_coolify_migrations
guest "$FINAL_PASSWORD" 'sudo /usr/bin/python3 -I -u -' \
  < "$repo_dir/scripts/dev/identity/verify-gitea-restore.py" || die "Gitea browser restore regression failed"
wait_ready "after restoring Gitea browser state"
guest "$FINAL_PASSWORD" "docker stop smolofis-standalone-smb" >/dev/null

# Prepare an offline test domain on the installed data filesystem before the
# signed update. The appliance runtime stays disabled throughout this check.
assert_directory_services_masked
if guest "$FINAL_PASSWORD" "smolofis-admin directory-prepare" >/dev/null 2>&1; then
  die "unprivileged offline directory preparation was accepted"
fi
directory_state_hash="$(guest "$FINAL_PASSWORD" "sudo bash -se" <<'EOF'
umask 077
plan=/etc/smolofis/directory-plan.json
data=/var/lib/smolofis/directory
test ! -e "$plan"
test ! -e "$data"
test ! -L "$data"
before=$(sha256sum /etc/resolv.conf /etc/hosts /etc/samba/smb.conf)
(set -o noclobber; cat > "$plan" <<'JSON'
{"version":1,"dns_domain":"office.smolofis.test","short_domain":"SMOLOFIS","hostname":"smolofis-dc","address":"192.168.254.10","forwarder":null,"bind_loopback":false}
JSON
)
if absent=$(smolofis-admin directory-status); then exit 1; fi
python3 -c 'import json,sys; assert json.load(sys.stdin)["phase"] == "absent"' <<< "$absent"
test ! -e "$data"
prepared=$(smolofis-admin directory-prepare)
python3 -c 'import json,sys; r=json.load(sys.stdin); assert r["phase"] == "prepared" and not r["service_started_by_command"] and not r["dns_changed_by_command"]' <<< "$prepared"
test "$prepared" = "$(smolofis-admin directory-prepare)"
test "$prepared" = "$(smolofis-admin directory-status)"
samba-tool ntacl sysvolcheck --configfile="$data/domain/etc/smb.conf" >&2
policy=$(samba-tool domain passwordsettings show --configfile="$data/domain/etc/smb.conf" -H "$data/domain/private/sam.ldb")
grep -qx 'Minimum password age (days): 0' <<< "$policy"
grep -qx 'Maximum password age (days): 0' <<< "$policy"
test "$before" = "$(sha256sum /etc/resolv.conf /etc/hosts /etc/samba/smb.conf)"
sha256sum "$data/bootstrap-state.json"
EOF
)" || die "packaged offline directory preparation failed"
log "PASS  packaged offline directory preparation is repeatable and preserves host DNS and Samba configuration"

assert_directory_state_preserved() {
  assert_directory_services_masked
  guest "$FINAL_PASSWORD" "sudo smolofis-admin directory-status && sudo samba-tool ntacl sysvolcheck --configfile=/var/lib/smolofis/directory/domain/etc/smb.conf" >/dev/null \
    || die "prepared directory or SYSVOL ACLs are unavailable"
  [[ "$(guest "$FINAL_PASSWORD" "sudo sha256sum /var/lib/smolofis/directory/bootstrap-state.json")" == "$directory_state_hash" ]] \
    || die "prepared directory identity changed"
  log "PASS  prepared directory identity and SYSVOL ACLs survive boot with Samba services masked"
}

# gitea and other services keep their normal network; use a temporary directory
# address on a dummy interface for the live DNS and LDAPS acceptance check.
people_work=/var/lib/smolofis/ci-people
guest "$FINAL_PASSWORD" "sudo install -d -m 0700 '$people_work' && sudo mkdir -m 0700 '$people_work/units'"
tar -C "$repo_dir/config/systemd" -cf - \
  smolofis-admin-worker.service smolofis-admin-worker.service.d \
  smolofis-console-preview.service smolofis-console-preview.service.d \
  | guest "$FINAL_PASSWORD" "sudo tar -xf - -C '$people_work/units'"
guest "$FINAL_PASSWORD" "sudo install -m 0600 /dev/stdin '$people_work/member.conf'" \
  < "$repo_dir/scripts/shares/office-member.conf"
guest "$FINAL_PASSWORD" "sudo install -m 0600 /dev/stdin '$people_work/check.py'" \
  < "$repo_dir/scripts/dev/identity/verify-people-lifecycle.py"
guest "$FINAL_PASSWORD" "sudo bash -se" <<'EOF' || die "live directory and People acceptance failed"
umask 077
unit=smolofis-directory.service
tls=/etc/smolofis/directory-tls
hostname=smolofis-dc.office.smolofis.test
test "$(systemctl is-enabled "$unit" || true)" = disabled
test ! -e "$tls"
test ! -L "$tls"
work=$(mktemp -d /var/lib/smolofis/ci-people/snapshot-test.XXXXXXXX)
cp /etc/hosts "$work/hosts"
ip link add smolofis-adtest type dummy
cleanup() {
    systemctl stop "$unit"
    if [[ -n "${fixture_pid:-}" ]]; then
        kill "$fixture_pid" 2>/dev/null || true
        wait "$fixture_pid" 2>/dev/null || true
    fi
    ip link del smolofis-adtest
    cat "$work/hosts" > /etc/hosts
    rm -rf "$work" "$tls"
}
trap cleanup EXIT
/usr/bin/python3 -I /usr/local/lib/smolofis/directory-bootstrap.py backup > "$work/offline.tar.gz"
tar -dzf "$work/offline.tar.gz" -C / var/lib/smolofis/directory/domain/private/sam.ldb
if systemctl is-active --quiet "$unit"; then exit 1; fi
echo 'PASS: offline directory snapshot kept the service stopped'
ip addr add 192.168.254.10/32 dev smolofis-adtest
ip link set smolofis-adtest up
printf '192.168.254.10 %s\n' "$hostname" >> /etc/hosts
python3 -u - <<'PY' > "$work/loopback-listener" &
import socket

with socket.socket() as listener:
    listener.bind(('127.0.0.1', 445))
    listener.listen()
    print('listening')
    while True:
        client, _ = listener.accept()
        with client:
            try:
                client.sendall(b'fixture')
            except ConnectionError:
                pass
PY
fixture_pid=$!
for attempt in {1..10}; do
    if grep -qx listening "$work/loopback-listener"; then break; fi
    sleep 1
done
grep -qx listening "$work/loopback-listener"
if systemctl start "$unit"; then exit 1; fi
if systemctl is-active --quiet "$unit"; then exit 1; fi
systemctl reset-failed "$unit"
install -d -m 0700 "$tls"
openssl req -new -newkey rsa:2048 -nodes -x509 -days 2 -subj '/CN=SmolOfis ISO fixture CA' \
    -addext 'keyUsage=critical,keyCertSign,cRLSign' \
    -keyout "$work/ca.key" -out "$tls/ca.pem" >/dev/null 2>&1
openssl req -new -newkey rsa:2048 -nodes -subj "/CN=$hostname" \
    -keyout "$tls/key.pem" -out "$work/server.csr" >/dev/null 2>&1
printf 'subjectAltName=DNS:%s,DNS:console.iso-people.ts.net\nextendedKeyUsage=serverAuth\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\n' \
    "$hostname" > "$work/extensions"
openssl x509 -req -in "$work/server.csr" -CA "$tls/ca.pem" -CAkey "$work/ca.key" \
    -CAserial "$work/ca.srl" -CAcreateserial -days 1 -extfile "$work/extensions" \
    -out "$tls/cert.pem" >/dev/null 2>&1
chmod 0600 "$tls"/*.pem
chmod 0644 "$tls/key.pem"
if systemctl start "$unit"; then exit 1; fi
chmod 0600 "$tls/key.pem"
systemctl reset-failed "$unit"
if ! systemctl start "$unit"; then
    systemctl status --no-pager "$unit" >&2 || true
    journalctl --boot --no-pager --unit "$unit" --lines=60 >&2 || true
    exit 1
fi
systemctl is-active --quiet "$unit"
python3 - <<'PY'
import socket
import time

with socket.create_connection(('127.0.0.1', 445), timeout=3) as client:
    with client.makefile('rb') as stream:
        assert stream.read(7) == b'fixture'
for attempt in range(20):
    try:
        with socket.create_connection(('192.168.254.10', 445), timeout=1):
            break
    except OSError:
        if attempt == 19:
            raise
        time.sleep(1)
PY
/usr/bin/python3 -I /var/lib/smolofis/ci-people/check.py prepare "$tls"

# Exercise the installed nightly unit while the synthetic controller is live.
backups=/var/lib/smolofis/backups
previous=$(smolofis-backup list | tail -n 1)
before=$(systemctl show --property=InvocationID --value "$unit")
if flock -n /var/lib/smolofis/.directory-bootstrap.lock smolofis-backup run; then exit 1; fi
test "$before" = "$(systemctl show --property=InvocationID --value "$unit")"
test "$previous" = "$(smolofis-backup list | tail -n 1)"
test -z "$(find "$backups" -maxdepth 1 -name '.partial-*' -print -quit)"
if ! systemctl start smolofis-backup.service; then
    journalctl -b --no-pager -u smolofis-backup.service -n 30 >&2
    systemctl show -p ActiveState,Result,ExecMainCode,ExecMainStatus,MainPID,ControlPID "$unit" >&2
    exit 1
fi
systemctl is-active --quiet "$unit"
test "$before" != "$(systemctl show --property=InvocationID --value "$unit")"
latest=$(smolofis-backup list | tail -n 1)
test "$previous" != "$latest"
(
    cd "$backups/$latest"
    test "$(stat -c '%a:%u' directory.tar.gz)" = 600:0
    sha256sum --check directory.tar.gz.sha256
    tar -tzf config.tar.gz > "$work/config.list"
    if grep -Eq '^etc/smolofis/(directory-plan.json|directory-tls|managed-groups.json)' "$work/config.list"; then exit 1; fi
    mkdir "$work/snapshot"
    tar --numeric-owner --acls --xattrs --xattrs-include='*' -xzf directory.tar.gz -C "$work/snapshot"
)
saved="$work/snapshot/var/lib/smolofis/directory"
for file in bootstrap-state.json bootstrap-admin.secret domain/etc/smb.conf; do
    cmp "/var/lib/smolofis/directory/$file" "$saved/$file"
done
test -s "$saved/domain/private/sam.ldb"
for file in /etc/smolofis/directory-plan.json "$tls"/{key,cert,ca}.pem; do
    cmp "$file" "$work/snapshot$file"
done
python3 - "$saved/domain" <<'PY'
import os, pathlib, sys
root = pathlib.Path(sys.argv[1])
assert any('security.NTACL' in os.listxattr(path) for path in root.rglob('sysvol/**/*'))
PY
echo 'PASS: directory contention refused, scheduled snapshot preserved identity, TLS and SYSVOL ACLs, and DNS/LDAPS restarted'
# The People fixture leaves its enrollment and reader in place, with the
# console and worker stopped. Exercise recovery against a real group change.
data=/var/lib/smolofis/directory
config=/etc/smolofis
enrollment=$(sha256sum "$config/panel-enrollment.json")
policy=$(sha256sum "$config/managed-groups.json")
identity_check() {
    /usr/bin/python3 -I - "$1" "$work/identity" <<'PY'
import pathlib, runpy, sys
lab = runpy.run_path('/var/lib/smolofis/ci-people/check.py')
db = lab['samdb']()
entry = lab['entry'](db, lab['TARGET'])
identity = bytes(entry['objectGUID'][0]) + bytes(entry['objectSid'][0])
record = pathlib.Path(sys.argv[2])
if sys.argv[1] == 'change':
    assert not lab['member'](db)
    record.write_bytes(identity)
    db.add_remove_group_members(lab['OFFICE_GROUP'], [lab['TARGET']], True)
    assert lab['member'](db)
else:
    assert record.read_bytes() == identity
    assert lab['member'](db) == (sys.argv[1] == 'rollback')
PY
}
identity_check change
touch "$data/post-backup"
printf '[]\n' > "$config/managed-groups.json"
before=$(systemctl show --property=InvocationID --value "$unit")
if smolofis-backup restore-directory "$latest"; then exit 1; fi
invalid=20000101T000000Z
mkdir -m 0700 "$backups/$invalid"
cp "$backups/$latest/directory.tar.gz.sha256" "$backups/$invalid/"
printf 'truncated' > "$backups/$invalid/directory.tar.gz"
if smolofis-backup restore-directory "$invalid" --yes; then exit 1; fi
rm -r "$backups/$invalid"
test "$before" = "$(systemctl show --property=InvocationID --value "$unit")"
test -f "$data/post-backup"
echo 'PASS: unconfirmed and corrupted directory restores refused before service disruption'

# Refuse only the replacement tree at startup. The original still has the marker.
override=/run/systemd/system/smolofis-directory.service.d
mkdir "$override"
printf '[Service]\nExecStartPre=/usr/bin/test -f %s/post-backup\n' "$data" > "$override/restore-test.conf"
systemctl daemon-reload
if smolofis-backup restore-directory "$latest" --yes; then exit 1; fi
systemctl is-active --quiet "$unit"
test "$before" != "$(systemctl show --property=InvocationID --value "$unit")"
test -f "$data/post-backup"
grep -Fxq '[]' "$config/managed-groups.json"
identity_check rollback
rm "$override/restore-test.conf"
rmdir "$override"
systemctl daemon-reload
echo 'PASS: failed replacement startup returned prior files, membership, policy and running directory'

# Exercise the enrollment probe with diagnostics enabled. Its stdout must
# remain one JSON document even when the setup check logs a message.
RUST_LOG=smolofis_panel::setup=debug smolofis-backup restore-directory "$latest" --yes
echo 'PASS: directory recovery parsed the console report with debug logging enabled'
systemctl is-active --quiet "$unit"
test ! -e "$data/post-backup"
test "$enrollment" = "$(sha256sum "$config/panel-enrollment.json")"
test "$policy" = "$(sha256sum "$config/managed-groups.json")"
identity_check restored
samba-tool ntacl sysvolcheck --configfile="$data/domain/etc/smb.conf"
test ! -e "$config/.directory-recovery"
test ! -e /var/lib/smolofis/.directory-recovery
(cd "$backups/$latest" && sha256sum --check directory.tar.gz.sha256)
echo 'PASS: directory restore recovered account GUID/SID, membership, SYSVOL and policy, and retained console enrollment'
/usr/bin/python3 -I /var/lib/smolofis/ci-people/check.py office
rm "$config"/{panel-enrollment.json,panel-auth.json,ci-people-reader-password,ci-people-ca.pem,managed-groups.json}
systemctl stop "$unit"
if systemctl is-active --quiet "$unit"; then exit 1; fi
EOF
wait_gitea
assert_directory_services_masked
log "PASS  office directory requires trusted TLS material and serves verified LDAPS and DNS when explicitly started"

assert_administration_disabled

# A locked synthetic enrollment exercises persistent schema-v2 receipts and
# archived/checkpoint-only history without configuring directory access or enabling the console.
guest "$FINAL_PASSWORD" "sudo bash -s prepare" \
  < "$(dirname "$0")/dev/identity/verify-audit-lifecycle.sh" \
  || die "could not prepare audit lifecycle fixture"
log "PASS  locked audit lifecycle fixture prepared before signed update"
guest "$FINAL_PASSWORD" "sudo install -o root -g root -m 0600 /dev/null /etc/smolofis/console-autostart" \
  || die "could not persist the console opt-in for the locked-enrollment boot check"

# Standalone Office permissions and People account changes are opted in with
# markers on the data partition; drop-ins under /etc/systemd would be lost with
# the system slot.
guest "$FINAL_PASSWORD" "sudo install -o root -g root -m 0600 /dev/null /etc/smolofis/office-permissions" \
  || die "could not write the office-permissions marker"
guest "$FINAL_PASSWORD" "sudo install -o root -g root -m 0600 /dev/null /etc/smolofis/directory-writes" \
  || die "could not write the directory-writes marker"

# Office file service: join with the shipped image and unit, then prove below
# that it serves again after the signed update and the rollback, without a new
# join. The stand-in directory image is built on the test host and never ships.
office_dc_image=$(docker build -q --platform linux/amd64 -f "$repo_dir/scripts/shares/OfficeLabDirectory.Dockerfile" "$repo_dir/scripts/shares")
docker save "$office_dc_image" | gzip -1 | guest "$FINAL_PASSWORD" "docker load >/dev/null && docker tag '$office_dc_image' smolofis-office-lab-dc:ci"
guest "$FINAL_PASSWORD" "sudo bash -s setup" < "$repo_dir/scripts/dev/office-files-ci.sh" \
  || { diagnose_guest; die "office file service setup failed"; }
log "PASS  office file service joins the directory and serves group-based access"

BUNDLE="${WORK}/bundle"
mkdir -p "$BUNDLE"
ssh-keygen -q -t ed25519 -N '' -C test -f "${WORK}/test-key"
printf 'smolofis-release %s\n' "$(cut -d' ' -f1,2 "${WORK}/test-key.pub")" > "${BUNDLE}/signers"
cat > "${BUNDLE}/smolofis-manifest.txt" <<EOF
VERSION=9999.0.0
ISO=update.iso
SHA256=$(sha256sum "$ISO" | cut -d' ' -f1)
EOF
ssh-keygen -q -Y sign -f "${WORK}/test-key" -n smolofis-release "${BUNDLE}/smolofis-manifest.txt"
ln "$ISO" "${BUNDLE}/update.iso" 2>/dev/null || cp "$ISO" "${BUNDLE}/update.iso"

guest "$FINAL_PASSWORD" "sudo install -d -o smolofis /var/lib/smolofis/update-test"
SSHPASS="$FINAL_PASSWORD" sshpass -e scp -P "$SSH_PORT" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
  -o LogLevel=ERROR "${BUNDLE}"/* "smolofis@127.0.0.1:/var/lib/smolofis/update-test/"
readonly APPLY="sudo smolofis-update apply --from /var/lib/smolofis/update-test --signers /var/lib/smolofis/update-test/signers --no-reboot"

guest "$FINAL_PASSWORD" "cp /var/lib/smolofis/update-test/smolofis-manifest.txt /tmp/manifest && sed -i s/9999.0.0/9999.0.1/ /var/lib/smolofis/update-test/smolofis-manifest.txt"
if guest "$FINAL_PASSWORD" "$APPLY" 2>/dev/null; then
  die "a tampered manifest was accepted"
fi
guest "$FINAL_PASSWORD" "cp /tmp/manifest /var/lib/smolofis/update-test/smolofis-manifest.txt"
log "PASS  tampered manifest rejected"

if guest "$FINAL_PASSWORD" "sudo smolofis-update apply --from /var/lib/smolofis/update-test --no-reboot" 2>/dev/null; then
  die "a manifest from an untrusted key was accepted"
fi
log "PASS  untrusted signing key rejected"

guest "$FINAL_PASSWORD" "$APPLY" >/dev/null || die "smolofis-update apply failed"
shutdown_vm "$FINAL_PASSWORD"

boot_vm "updated slot"
slot="$(booted_slot)"
[[ "$slot" == "system-b" ]] || die "the update booted ${slot}, not system-b"
[[ "$(guest "$FINAL_PASSWORD" "date +%Z")" == "+07" ]] || die "the time zone did not survive a reboot"
log "PASS  the time zone survives a reboot and an update"
wait_ready "after the A/B update"
guest "$FINAL_PASSWORD" "sudo bash -se" <<'EOF' || die "the console opt-in markers did not apply their drop-ins after the signed update"
has_env() { systemctl show --property=Environment --value "$1" | tr ' ' '\n' | grep -qx "$2"; }
for unit in smolofis-admin-worker.service smolofis-console-preview.service; do
  has_env "$unit" SMOLOFIS_OFFICE_PERMISSIONS=true
  has_env "$unit" SMOLOFIS_DIRECTORY_WRITES=true
  test -s "/run/systemd/generator/$unit.d/office-permissions.conf"
  test -s "/run/systemd/generator/$unit.d/directory-writes.conf"
done
systemctl show --property=ReadWritePaths --value smolofis-admin-worker.service | tr ' ' '\n' | grep -qx /etc/smolofis/standalone-smb
rm /etc/smolofis/office-permissions /etc/smolofis/directory-writes
systemctl daemon-reload
for unit in smolofis-admin-worker.service smolofis-console-preview.service; do
  if has_env "$unit" SMOLOFIS_OFFICE_PERMISSIONS=true; then exit 1; fi
  if has_env "$unit" SMOLOFIS_DIRECTORY_WRITES=true; then exit 1; fi
done
EOF
log "PASS  console opt-ins (Office permissions, People account changes) survive a signed update and turn off with their markers"

# LAN console route (step 3b). A stand-in listener on 8091 proves the network
# path: Traefik reaches it over a Docker bridge, the LAN cannot.
guest "$FINAL_PASSWORD" "sudo bash -se" <<'EOF' || die "the LAN console route or its firewall failed"
systemctl is-active --quiet smolofis-console-firewall.service
nft list table inet smolofis_console | grep -q 'tcp dport 8091 drop'
# set -e ignores negated commands, so test explicitly.
if systemctl is-active --quiet smolofis-console-preview.service; then exit 1; fi
install -d -m 0755 /run/console-lan-probe
echo console-lan-probe > /run/console-lan-probe/index.html
setsid runuser -u nobody -- python3 -m http.server 8091 --bind 0.0.0.0 --directory /run/console-lan-probe \
  >/dev/null 2>&1 < /dev/null &
smolofis-admin console-lan enable >/dev/null
smolofis-admin console-lan status | grep -qx 'route     installed'
for _ in $(seq 1 30); do
  curl -fsSk --max-time 5 --resolve smolofis.local:443:127.0.0.1 https://smolofis.local/ | grep -qx console-lan-probe && break
  sleep 1
done
curl -fsSk --max-time 5 --resolve smolofis.local:443:127.0.0.1 https://smolofis.local/ | grep -qx console-lan-probe
location=$(curl -sS --max-time 5 -o /dev/null -w '%{redirect_url}' -H 'Host: smolofis.local' http://127.0.0.1/console)
[[ "$location" == https://smolofis.local/console ]]
location=$(curl -sS --max-time 5 -o /dev/null -w '%{redirect_url}' -H 'Host: smolofis.local' http://127.0.0.1/me)
[[ "$location" == https://smolofis.local/me ]]
# Apps keep their routes: an app's Host rule (as Coolify deploys them) beats
# the console's catch-all, and Gitea and Coolify still answer on their own
# ports (they are not served through Traefik).
app_probe_clean_up() {
  rm -f /var/lib/smolofis/coolify/proxy/dynamic/console-lan-app-probe.yaml
  pkill -u nobody -f 'http.server 8092' || true
  rm -rf /run/console-lan-app
}
trap app_probe_clean_up EXIT
install -d -m 0755 /run/console-lan-app
echo app-probe > /run/console-lan-app/index.html
setsid runuser -u nobody -- python3 -m http.server 8092 --bind 0.0.0.0 --directory /run/console-lan-app \
  >/dev/null 2>&1 < /dev/null &
cat > /var/lib/smolofis/coolify/proxy/dynamic/console-lan-app-probe.yaml <<'YAML'
http:
  routers:
    console-lan-app-probe:
      entryPoints:
        - https
      rule: Host(`app.smolofis.test`)
      service: console-lan-app-probe
      tls: {}
  services:
    console-lan-app-probe:
      loadBalancer:
        servers:
          - url: http://host.docker.internal:8092
YAML
for _ in $(seq 1 30); do
  curl -fsSk --max-time 5 --resolve app.smolofis.test:443:127.0.0.1 https://app.smolofis.test/ | grep -qx app-probe && break
  sleep 1
done
app_route=$(curl -fsSk --max-time 5 --resolve app.smolofis.test:443:127.0.0.1 https://app.smolofis.test/)
console_route=$(curl -fsSk --max-time 5 --resolve smolofis.local:443:127.0.0.1 https://smolofis.local/)
app_probe_clean_up
trap - EXIT
[[ "$app_route" == app-probe && "$console_route" == console-lan-probe ]]
curl -fsS --max-time 10 http://127.0.0.1:3000/api/healthz >/dev/null
[[ "$(curl -sS --max-time 10 -o /dev/null -w '%{http_code}' http://127.0.0.1:8000/login)" =~ ^[23] ]]
# Step 3c: the device web CA. Browsers must trust the route by name and by LAN
# address, which they request without a server name.
smolofis-admin web-ca init >/dev/null
ca=/var/lib/smolofis/web-ca/ca.crt
lan=$(python3 -I /usr/local/lib/smolofis/web_ca.py status | python3 -c 'import json, sys; print((json.load(sys.stdin).get("lan_addresses") or [""])[0])')
[[ -n "$lan" ]] || { echo "the test VM needs a private LAN address for the web CA certificate" >&2; exit 1; }
for _ in $(seq 1 30); do
  curl -fsS --max-time 5 --cacert "$ca" --resolve smolofis.local:443:127.0.0.1 https://smolofis.local/ | grep -qx console-lan-probe && break
  sleep 1
done
curl -fsS --max-time 5 --cacert "$ca" --resolve smolofis.local:443:127.0.0.1 https://smolofis.local/ | grep -qx console-lan-probe
curl -fsS --max-time 5 --cacert "$ca" --connect-to "$lan:443:127.0.0.1:443" "https://$lan/" | grep -qx console-lan-probe
smolofis-admin web-ca renew | grep -q '"reason": "current"'
systemctl is-enabled --quiet smolofis-web-cert.timer
grep -qF "$(cat /var/lib/smolofis/web-ca-public/fingerprint.txt)" /etc/issue.d/50-smolofis-web-ca.issue
EOF
fingerprint=$(guest "$FINAL_PASSWORD" "cat /var/lib/smolofis/web-ca-public/fingerprint.txt") || die "no web CA fingerprint"
trust_page=$(curl -fsS --max-time 10 "http://127.0.0.1:${PROXY_PORT}/trust") || die "/trust did not load"
grep -qF "SHA-256 ${fingerprint}" <<<"$trust_page" || die "/trust does not show the web CA fingerprint"
trust_crt=$(curl -fsS --max-time 10 "http://127.0.0.1:${PROXY_PORT}/trust/smolofis-ca.crt") || die "/trust did not serve the CA certificate"
# The CA directory is root-only (0700), so read the private copy with sudo.
[[ "$trust_crt" == "$(guest "$FINAL_PASSWORD" "sudo cat /var/lib/smolofis/web-ca/ca.crt")" ]] \
  || die "/trust served a different certificate"
log "PASS  the device web CA certificate is trusted by name and LAN address, and /trust serves it with its fingerprint"
if curl -sS --max-time 5 "http://127.0.0.1:${CONSOLE_PORT}/" >/dev/null 2>&1; then
  die "port 8091 answered a LAN client"
fi
guest "$FINAL_PASSWORD" "sudo bash -se" <<'EOF' || die "disabling the LAN console route failed"
smolofis-admin console-lan disable >/dev/null
test ! -e /etc/smolofis/console-lan
rm -rf /var/lib/smolofis/web-ca /var/lib/smolofis/web-ca-public /etc/issue.d/50-smolofis-web-ca.issue \
  /var/lib/smolofis/coolify/proxy/certs/smolofis-console.* /var/lib/smolofis/coolify/proxy/dynamic/smolofis-console-tls.yaml
pkill -u nobody -f 'http.server 8091' || true
rm -rf /run/console-lan-probe
for _ in $(seq 1 30); do
  code=$(curl -sS --max-time 5 -o /dev/null -w '%{http_code}' -H 'Host: smolofis.local' http://127.0.0.1/console)
  [[ "$code" == 404 ]] && exit 0
  sleep 1
done
exit 1
EOF
log "PASS  the LAN console route reaches the backend through Traefik only; port 8091 stays closed to the LAN; an app Host rule still wins, and Gitea and Coolify answer on their own ports"
if ! guest "$FINAL_PASSWORD" "systemctl is-enabled smolofis-runner-health.timer && systemctl is-active smolofis-runner-health.timer"; then
  die "runner health timer is not enabled and active after boot"
fi
deadline=$(( SECONDS + 60 ))
until guest "$FINAL_PASSWORD" "sudo -u smolofis-panel grep -qx running /run/smolofis-runner-health/state"; do
  (( SECONDS < deadline )) || die "runner timer did not publish a readable running sample after boot"
  sleep 3
done
log "PASS  runner health timer samples the running container after boot"
guest "$FINAL_PASSWORD" "sudo bash -se" <<'EOF' || die "paused runner state or appliance readiness was incorrect"
docker pause smolofis-gitea-runner >/dev/null
trap 'docker unpause smolofis-gitea-runner >/dev/null' EXIT
systemctl start smolofis-runner-health.service
runuser -u smolofis-panel -- grep -qx paused /run/smolofis-runner-health/state
# Wait beyond one core polling interval to verify readiness during the pause.
sleep 6
state=$(curl -fsS --max-time 5 http://127.0.0.1:8090/api/state)
python3 -c 'import json,sys; state=json.load(sys.stdin); assert state["phase"] == "ready" and len(state["services"]) == 3' <<<"$state"
EOF
log "PASS  paused runner remains visible to the panel without affecting readiness"
deadline=$(( SECONDS + 120 ))
until [[ "$(slot_status active)" == "system-b" ]]; do
  (( SECONDS < deadline )) || die "system-b was not promoted"
  sleep 5
done
log "PASS  update booted and was promoted to the active slot"
guest "$FINAL_PASSWORD" "set -e
  test -f /etc/smolofis/console-autostart
  for attempt in \$(seq 1 30); do
    if systemctl is-active --quiet smolofis-console-autostart.service; then break; fi
    sleep 2
  done
  systemctl is-active --quiet smolofis-console-autostart.service
  for unit in smolofis-directory.service smolofis-admin-worker.service \
    smolofis-console-preview.service smolofis-console-https-preview.service; do
    if systemctl is-active --quiet \"\$unit\"; then exit 1; fi
  done
  sudo systemctl stop smolofis-console-autostart.timer smolofis-console-autostart.service
  sudo unlink /etc/smolofis/console-autostart" \
  || die "persistent console opt-in did not honor locked enrollment on boot"
log "PASS  console startup honored locked enrollment after a signed update and reboot"
guest "$FINAL_PASSWORD" "sudo bash -s verify" \
  < "$(dirname "$0")/dev/identity/verify-audit-lifecycle.sh" \
  || die "audit history or enrollment changed across signed update"
log "PASS  audit/checkpoint history and locked schema-v2 enrollment survive signed update"
guest "$FINAL_PASSWORD" "sudo bash -s recover-journal" \
  < "$(dirname "$0")/dev/identity/verify-audit-lifecycle.sh" \
  || die "operation journal recovery/execution failed after signed update"
log "PASS  operation journal recovers interrupted work and completes fresh identity check"
guest "$FINAL_PASSWORD" "sudo /usr/bin/python3 -I '$people_work/check.py' recover" \
  || die "People operation journal recovery failed after signed update"
assert_administration_disabled
assert_setup_check_blocked
assert_directory_state_preserved
guest "$FINAL_PASSWORD" "sudo bash -s verify" < "$repo_dir/scripts/dev/office-files-ci.sh" \
  || { diagnose_guest; die "office file service did not survive the signed update"; }
log "PASS  office file service serves again after a signed update and reboot, without a new join"


guest "$FINAL_PASSWORD" "$APPLY" >/dev/null || die "second smolofis-update apply failed"
guest "$FINAL_PASSWORD" "sudo mount -o remount,rw /run/live/medium && sudo truncate -s 4096 /run/live/medium/system-a/filesystem.squashfs && sync" \
  || die "could not corrupt system-a"
shutdown_vm "$FINAL_PASSWORD"

# The failed slot panics and reboots, so this boot must allow a reset.
REBOOT_ARGS=()
boot_vm "corrupted slot, expecting rollback"
slot="$(booted_slot)"
[[ "$slot" == "system-b" ]] || die "rollback booted ${slot}, not system-b"
log "PASS  a failed update rolled back to the previous slot"

# Logged-in but still booting, so wait for the stack before judging its logs.
wait_ready "after the rollback"
guest "$FINAL_PASSWORD" "sudo bash -s verify" \
  < "$(dirname "$0")/dev/identity/verify-audit-lifecycle.sh" \
  || die "audit history or enrollment changed across rollback"
log "PASS  audit/checkpoint history and locked schema-v2 enrollment survive rollback"
guest "$FINAL_PASSWORD" "sudo /usr/bin/python3 -I '$people_work/check.py' verify" \
  || die "People operation history did not survive fallback"
assert_administration_disabled
assert_setup_check_blocked
assert_directory_state_preserved
guest "$FINAL_PASSWORD" "sudo bash -s verify" < "$repo_dir/scripts/dev/office-files-ci.sh" \
  || { diagnose_guest; die "office file service did not survive the rollback"; }
log "PASS  office file service serves again after a rollback"


support_rc=0
support_output="$(guest "$FINAL_PASSWORD" "sudo smolofis-support" 2>&1)" || support_rc=$?
bundle="$(tail -n 1 <<<"$support_output")"
if [[ $support_rc -ne 0 || "$bundle" != /var/lib/smolofis/support-*.tar.gz ]]; then
  echo "smolofis-support exited ${support_rc}: ${support_output}"
  wait_login "$FINAL_PASSWORD" || true
  guest "$FINAL_PASSWORD" "uptime -p; sudo journalctl --list-boots --no-pager | tail -n 3; sudo journalctl -b --no-pager -n 30 -u ssh" 2>&1 || true
  diagnose_guest
  die "smolofis-support did not produce a bundle"
fi

leaks="$(guest "$FINAL_PASSWORD" "sudo bash -s ${bundle}" <<'EOF'
. /etc/smolofis/admin.env
. /etc/smolofis/runner.env
mkdir -p /tmp/support
tar -xzf "$1" -C /tmp/support
[[ -s /tmp/support/journal.txt ]] || echo "journal.txt is missing"
for name in GITEA_ADMIN_PASSWORD COOLIFY_ADMIN_PASSWORD GITEA_RUNNER_REGISTRATION_TOKEN; do
  [[ -n "${!name}" ]] || echo "${name} is empty"
  grep -rlF -- "${!name}" /tmp/support | sed "s,/tmp/support/,${name} found in ," || true
done
EOF
)"
[[ -z "$leaks" ]] || die "support bundle failed: ${leaks//$'\n'/, }"
log "PASS  support bundle works and contains no secrets"

log "install test PASSED (${FIRMWARE})"
