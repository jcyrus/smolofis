#!/bin/sh
#
# smolofis-opt-ins — systemd generator for the private console's persistent
# opt-ins.
#
# The root filesystem's writable layer is a tmpfs, so drop-ins written under
# /etc/systemd are lost on every reboot and signed update. Each opt-in lives on
# the data partition instead: an empty root-owned 0600 file named after it in
# /etc/smolofis. live-boot mounts /etc/smolofis before systemd starts, so this
# generator sees the markers at boot and on daemon-reload.
#
#   office-permissions  standalone Office permissions (SMOLOFIS_OFFICE_PERMISSIONS)
#   directory-writes    account creation, password reset and disablement on the
#                       People page (SMOLOFIS_DIRECTORY_WRITES)
#
# For each valid marker, apply that opt-in's shipped drop-ins for the admin
# worker and the private console. A generator must not fail the boot, so a
# missing or malformed marker, or any copy error, results in no drop-ins for
# that opt-in.

out=${1:-}
[ -n "${out}" ] || exit 0

for feature in office-permissions directory-writes; do
    marker=/etc/smolofis/${feature}
    source_dir=/usr/lib/smolofis/opt-ins/${feature}
    [ -f "${marker}" ] && [ ! -L "${marker}" ] || continue
    [ "$(stat -c '%u:%g:%a:%s:%h' "${marker}" 2>/dev/null)" = "0:0:600:0:1" ] || continue
    for unit in smolofis-admin-worker.service smolofis-console-preview.service; do
        mkdir -p "${out}/${unit}.d" || continue
        cp "${source_dir}/${unit}.conf" "${out}/${unit}.d/${feature}.conf" || continue
    done
done
exit 0
