#!/bin/sh
#
# smolofis-office-permissions — systemd generator for standalone Office
# permissions.
#
# The root filesystem's writable layer is a tmpfs, so drop-ins written under
# /etc/systemd are lost on every reboot and signed update. The opt-in lives on
# the data partition instead: an empty root-owned 0600 file at
# /etc/smolofis/office-permissions. live-boot mounts /etc/smolofis before
# systemd starts, so this generator sees it at boot and on daemon-reload.
#
# When the marker is valid, apply the shipped drop-ins for the admin worker
# and the private console. Otherwise generate nothing. A generator must not
# fail the boot, so every problem results in no drop-ins.

marker=/etc/smolofis/office-permissions
source_dir=/usr/lib/smolofis/office-permissions
out=${1:-}

[ -n "${out}" ] || exit 0
[ -f "${marker}" ] && [ ! -L "${marker}" ] || exit 0
[ "$(stat -c '%u:%g:%a:%s:%h' "${marker}" 2>/dev/null)" = "0:0:600:0:1" ] || exit 0

for unit in smolofis-admin-worker.service smolofis-console-preview.service; do
    mkdir -p "${out}/${unit}.d" || exit 0
    cp "${source_dir}/${unit}.conf" "${out}/${unit}.d/office-permissions.conf" || exit 0
done
exit 0
