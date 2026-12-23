#!/usr/bin/env bash
#
# office-files-entrypoint — start-up for the SmolOfis office file service.
#
#   join <directory-host>   join the directory; reads the directory
#                           administrator password from stdin
#   testjoin                verify the machine account against the directory
#   serve                   run winbindd and smbd until either exits
#   acl-existing-live       inside the serving container: grant the share
#                           groups on existing files through its winbindd
#
# The rendered configuration is mounted at /etc/samba (read-only). Samba's
# state, including the machine account secret, is mounted at /var/lib/samba
# so the join survives container re-creation and appliance updates.

set -euo pipefail

readonly SECRETS=/var/lib/samba/private/secrets.tdb
readonly ACLS=/etc/samba/office-files-acl.tsv

log() { printf '[office-files] %s\n' "$*" >&2; }
die() { log "ERROR: $*"; exit 1; }

[[ -f /etc/samba/smb.conf ]] || die "missing /etc/samba/smb.conf; run 'smolofis-admin office-files render'"
install -d -m 0700 /var/lib/samba/private
install -d -m 0755 /var/cache/samba /run/samba

# The ACL entry name for a row of the ACL table: "g:<gid>" for a directory
# group, or "u:nobody" for "@guest", the guest account of guest-read shares.
acl_entry() {
    local group=$1 gid
    if [[ "${group}" == "@guest" ]]; then
        printf 'u:nobody'
        return 0
    fi
    gid="$(getent group "${group}" | cut -d: -f3)" \
        || die "directory group '${group}' cannot be resolved"
    [[ -n "${gid}" ]] || die "directory group '${group}' has no ID"
    printf 'g:%s' "${gid}"
}

# Grant directory groups (and the guest account on guest-read shares) their
# access on each share root. Default entries make new files and folders
# inherit the same access. Existing content is not changed here; a migration
# applies it once, recursively.
apply_share_acls() {
    [[ -f "${ACLS}" ]] || return 0
    local path group perm entry
    while IFS=$'\t' read -r path group perm; do
        [[ -n "${path}" && "${path}" != \#* ]] || continue
        [[ -d "${path}" ]] || die "share folder ${path} is missing"
        entry="$(acl_entry "${group}")"
        setfacl -m "${entry}:${perm},d:${entry}:${perm},m::rwx,d:m::rwx" "${path}"
    done < "${ACLS}"
}

# Grant the share groups on everything already in each share, for a migration
# from another file server. Directories also get the default entries, so new
# files inherit them.
apply_existing_acls() {
    [[ -f "${ACLS}" ]] || return 0
    local path group perm entry
    while IFS=$'\t' read -r path group perm; do
        [[ -n "${path}" && "${path}" != \#* ]] || continue
        [[ -d "${path}" ]] || die "share folder ${path} is missing"
        entry="$(acl_entry "${group}")"
        # X: execute only on directories (and files that already have it).
        setfacl -R -P -m "${entry}:${perm//x/X},m::rwX" "${path}"
        find "${path}" -type d -exec setfacl -m "d:${entry}:${perm},d:m::rwx" {} +
    done < "${ACLS}"
}

wait_for_trust() {
    local _
    for _ in $(seq 1 60); do
        if wbinfo -t >/dev/null 2>&1; then
            return 0
        fi
        sleep 1
    done
    return 1
}

case "${1:-serve}" in
    join)
        [[ $# -eq 2 ]] || die "usage: join <directory-host>"
        # net reads the password from stdin when it is not a terminal.
        net ads join --no-dns-updates -S "$2" -U Administrator
        net ads testjoin
        ;;
    testjoin)
        exec net ads testjoin
        ;;
    acl-existing)
        [[ -s "${SECRETS}" ]] || die "not joined to the directory; run 'smolofis-admin office-files join'"
        winbindd --foreground --no-process-group &
        winbind_pid=$!
        wait_for_trust || die "the directory did not confirm this member's trust within 60 seconds"
        apply_existing_acls
        kill -TERM "${winbind_pid}" 2>/dev/null || true
        wait "${winbind_pid}" 2>/dev/null || true
        log "granted share groups and guest reads on existing files"
        ;;
    acl-existing-live)
        # A second winbindd on the same state would disturb the serving one,
        # so this runs in the serving container and uses its winbindd.
        wbinfo -t >/dev/null 2>&1 || die "the serving member has no trusted directory connection"
        apply_existing_acls
        log "granted share groups and guest reads on existing files"
        ;;
    serve)
        [[ -s "${SECRETS}" ]] || die "not joined to the directory; run 'smolofis-admin office-files join'"
        winbindd --foreground --no-process-group --debug-stdout &
        winbind_pid=$!
        trap 'kill -TERM "${winbind_pid}" "${smbd_pid:-}" 2>/dev/null || true' TERM INT
        wait_for_trust || die "the directory did not confirm this member's trust within 60 seconds"
        apply_share_acls
        smbd --foreground --no-process-group --debug-stdout &
        smbd_pid=$!
        log "serving office files"
        # Exit when either daemon stops, so systemd restarts the service.
        set +e
        wait -n "${winbind_pid}" "${smbd_pid}"
        status=$?
        kill -TERM "${winbind_pid}" "${smbd_pid}" 2>/dev/null
        wait
        exit "${status}"
        ;;
    *)
        die "unknown command: $1"
        ;;
esac
