#!/usr/bin/env bash
#
# smolofis-backup — back up Gitea, Coolify, device secrets, standalone SMB and native AD.
#
# Gitea and deployed apps are stopped briefly so that their databases are copied
# consistently, which keeps a restore to a single tar extract. Backups
# include /etc/smolofis, because Coolify cannot decrypt its database without
# APP_KEY. They sit on the data partition, so to survive a disk failure set
# BACKUP_REMOTE=user@host:/path in /etc/smolofis/backup.env. Each backup is then
# copied there over SSH. The target receives secrets, so it must be trusted.
#
# Usage:
#   sudo smolofis-backup run
#   sudo smolofis-backup list
#   sudo smolofis-backup push
#   sudo smolofis-backup push-key
#   sudo smolofis-backup restore <name> --yes
#   sudo smolofis-backup restore-directory <name> --yes
#   sudo smolofis-backup office-backup|office-list
#   sudo smolofis-backup office-restore <name> --yes
#   sudo smolofis-backup office-vault {init|list|store|fetch|prune|run|status|test-alert}

set -euo pipefail

readonly STATE_ROOT="/var/lib/smolofis"
readonly BACKUP_ROOT="${STATE_ROOT}/backups"
readonly KEEP=7
readonly VOLUME_ROOT="/var/lib/docker/volumes"
readonly REMOTE_ENV="/etc/smolofis/backup.env"
readonly PUSH_KEY="/etc/smolofis/identity/backup_ed25519"
readonly SMB_SERVICE=smolofis-standalone-smb
readonly SMB_CONFIG=etc/smolofis/standalone-smb
readonly SMB_DATA="${STATE_ROOT}/standalone-smb"
readonly DIRECTORY_DATA="${STATE_ROOT}/directory"
readonly DIRECTORY_EXCLUDES=(--exclude=etc/smolofis/directory-plan.json
    --exclude=etc/smolofis/directory-tls --exclude=etc/smolofis/managed-groups.json)

log() { printf '[smolofis-backup] %s\n' "$*"; }
die() { printf '[smolofis-backup] ERROR: %s\n' "$*" >&2; exit 1; }

[[ ${EUID} -eq 0 ]] || die "must run as root (use sudo)"

lock_gitea() {
    local path
    exec 9>>/run/smolofis-gitea-maintenance.lock
    flock -n 9 || die "Gitea maintenance or another backup operation is active"
    for path in "${STATE_ROOT}/.directory-recovery" /etc/smolofis/.directory-recovery; do
        [[ ! -e "$path" && ! -L "$path" ]] || die "inspect interrupted directory recovery at $path"
    done
}

# Running containers deployed through Coolify, not its proxy or sentinel.
app_containers() {
    local container project
    docker ps -q --filter label=coolify.managed=true | while read -r container; do
        project="$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project"}}' "${container}")"
        if [[ -n "${project}" && "${project}" != "coolify-proxy" ]]; then
            echo "${container}"
        fi
    done
}

start_apps() {
    if [[ -n "${STOPPED_APPS:-}" ]]; then
        # shellcheck disable=SC2086
        docker start ${STOPPED_APPS} >/dev/null || log "could not restart every app"
    fi
    STOPPED_APPS=""
}

archive_app_volumes() {
    local output="$1" volumes
    STOPPED_APPS="$(app_containers | tr '\n' ' ')"
    [[ -n "${STOPPED_APPS// /}" ]] || return 0
    # shellcheck disable=SC2086
    volumes="$(docker inspect -f '{{range .Mounts}}{{if eq .Type "volume"}}{{.Name}}{{"\n"}}{{end}}{{end}}' ${STOPPED_APPS} | sort -u | grep . || true)"
    if [[ -z "${volumes}" ]]; then
        STOPPED_APPS=""
        return 0
    fi
    log "archiving deployed apps' data (stopped briefly)"
    # shellcheck disable=SC2086
    docker stop ${STOPPED_APPS} >/dev/null
    # shellcheck disable=SC2086
    tar -czf "${output}" -C "${VOLUME_ROOT}" ${volumes}
    start_apps
}

restore_app_volumes() {
    local archive="$1" volume
    [[ -f "${archive}" ]] || return 0
    log "restoring deployed apps' data"
    STOPPED_APPS="$(app_containers | tr '\n' ' ')"
    if [[ -n "${STOPPED_APPS// /}" ]]; then
        # shellcheck disable=SC2086
        docker stop ${STOPPED_APPS} >/dev/null
    fi
    for volume in $(tar -tzf "${archive}" | cut -d/ -f1 | sort -u); do
        docker volume create "${volume}" >/dev/null
        rm -rf "${VOLUME_ROOT:?}/${volume}/_data"
    done
    tar -xzf "${archive}" -C "${VOLUME_ROOT}"
    start_apps
}

archive_smb() (
    local output="$1" running path
    restart=0
    [[ -e "${SMB_DATA}" || -L "${SMB_DATA}" || -e "/${SMB_CONFIG}" || -L "/${SMB_CONFIG}" ]] || return 0
    for path in "/${SMB_CONFIG}" "${SMB_DATA}" "${SMB_DATA}"/{office,public,state}; do
        [[ -d "${path}" && ! -L "${path}" ]] || die "invalid standalone SMB backup path: ${path}"
    done
    running="$(docker container inspect --format '{{.State.Running}}' "${SMB_SERVICE}")"
    [[ "${running}" == true || "${running}" == false ]] || die "could not determine standalone SMB state"

    trap 'if (( restart )); then docker start "${SMB_SERVICE}" >/dev/null || die "could not restart standalone SMB"; fi' EXIT
    trap 'exit 129' HUP
    trap 'exit 130' INT
    trap 'exit 143' TERM
    if [[ "${running}" == true ]]; then
        log "stopping standalone SMB for a consistent file backup"
        restart=1
        docker stop "${SMB_SERVICE}" >/dev/null
    fi
    tar --acls --xattrs --numeric-owner -czf "${output}" \
        -C / "${SMB_CONFIG}" -C "${STATE_ROOT}" standalone-smb/{office,public,state}
    if (( restart )); then
        docker start "${SMB_SERVICE}" >/dev/null
        restart=0
    fi
)

archive_directory() (
    umask 077
    cd "$1"
    log "archiving the office directory (directory sign-in pauses briefly)"
    /usr/bin/python3 -I /usr/local/lib/smolofis/directory-bootstrap.py backup > directory.tar.gz
    # Verify the complete compressed stream and archive structure after service recovery.
    gzip -t directory.tar.gz
    tar -tzf directory.tar.gz >/dev/null
    sha256sum directory.tar.gz > directory.tar.gz.sha256
)

run_backup() (
    lock_gitea
    local name
    local -a config_excludes=()
    name="$(date -u +%Y%m%dT%H%M%SZ)"
    # Keep partial available to the exit trap if a backup step fails.
    install -d -m 0700 "${BACKUP_ROOT}"
    partial="$(mktemp -d "${BACKUP_ROOT}/.partial-${name}.XXXXXXXX")"
    STOPPED_APPS=""
    restart_gitea=0
    cleanup_backup() {
        start_apps
        if (( restart_gitea )); then
            docker start smolofis-gitea >/dev/null 2>&1 || log "could not restart Gitea"
        fi
        rm -rf -- "${partial}"
    }
    trap cleanup_backup EXIT
    trap 'exit 129' HUP
    trap 'exit 130' INT
    trap 'exit 143' TERM

    if [[ -e "${DIRECTORY_DATA}" || -L "${DIRECTORY_DATA}" ]]; then
        archive_directory "${partial}"
        config_excludes=("${DIRECTORY_EXCLUDES[@]}")
    fi

    log "dumping the Coolify database"
    docker exec smolofis-coolify-db pg_dump -U coolify -Fc coolify > "${partial}/coolify-db.dump"

    log "archiving Coolify files and device configuration"
    tar -czf "${partial}/coolify-files.tar.gz" --exclude=coolify/db --exclude=coolify/redis \
        --exclude=coolify/backups -C "${STATE_ROOT}" coolify
    tar -czf "${partial}/config.tar.gz" --exclude="${SMB_CONFIG}" "${config_excludes[@]}" \
        --exclude='etc/smolofis/office-vault-*' \
        --exclude='etc/smolofis/.smb-restore.*' -C / etc/smolofis

    archive_app_volumes "${partial}/app-volumes.tar.gz"
    archive_smb "${partial}/standalone-smb.tar.gz"

    log "archiving Gitea (stopped briefly)"
    restart_gitea=1
    docker stop smolofis-gitea >/dev/null
    tar -czf "${partial}/gitea.tar.gz" -C "${STATE_ROOT}" gitea
    docker start smolofis-gitea >/dev/null
    restart_gitea=0

    mv -T "${partial}" "${BACKUP_ROOT}/${name}"
    trap - EXIT
    exec 9>&-

    # Names sort by time, so everything before the last KEEP is expired.
    find "${BACKUP_ROOT}" -mindepth 1 -maxdepth 1 -type d -name '20*' | sort | head -n "-${KEEP}" \
        | xargs -r rm -rf
    log "backup complete: ${name}"
    if [[ -s "${REMOTE_ENV}" ]]; then
        run_push
    fi
)

ensure_push_key() {
    [[ -s "${PUSH_KEY}" ]] && return 0
    install -d -m 0700 "$(dirname "${PUSH_KEY}")"
    ssh-keygen -q -t ed25519 -N "" -C smolofis-backup -f "${PUSH_KEY}"
}

# The local copy stays complete, so a failed push never costs a backup.
run_push() {
    local remote
    remote="$(sed -n 's/^BACKUP_REMOTE=//p' "${REMOTE_ENV}" 2>/dev/null || true)"
    [[ -n "${remote}" ]] || die "set BACKUP_REMOTE=user@host:/path in ${REMOTE_ENV}"
    ensure_push_key
    log "copying backups to ${remote}"
    rsync -a --exclude='.partial-*' \
        -e "ssh -i ${PUSH_KEY} -o BatchMode=yes -o StrictHostKeyChecking=accept-new" \
        "${BACKUP_ROOT}/" "${remote}/"
    log "copy complete"
}

# Use separate staging directories so each install is a same-mount rename,
# including on appliances with separate persistent configuration and data mounts.
stage_smb_restore() {
    local archive="$1" path
    [[ -f "${archive}" && ! -L "${archive}" ]] || die "invalid standalone SMB archive"
    smb_config_stage="$(mktemp -d /etc/smolofis/.smb-restore.XXXXXXXX)"
    tar --acls --xattrs --xattrs-include='*' --numeric-owner -xzf "${archive}" \
        -C "${staging}/data" standalone-smb/{office,public,state} \
        -C "${smb_config_stage}" "${SMB_CONFIG}"
    for path in "${smb_config_stage}/${SMB_CONFIG}" "${staging}/data/standalone-smb"/{office,public,state}; do
        [[ -d "${path}" && ! -L "${path}" ]] || die "invalid staged standalone SMB directory"
    done
    path="${smb_config_stage}/${SMB_CONFIG}/smb.conf"
    [[ -f "${path}" && ! -L "${path}" ]] || die "standalone SMB archive has no regular smb.conf"
    for path in "/${SMB_CONFIG}" "${SMB_DATA}"; do
        if [[ -e "${path}" || -L "${path}" ]]; then
            [[ -d "${path}" && ! -L "${path}" ]] || die "invalid live standalone SMB directory"
        fi
    done
    sync -f "${smb_config_stage}"
}

restore_smb() (
    local container running=false committed=0 rollback_failed=0
    local new_config="${smb_config_stage}/${SMB_CONFIG}" new_data="${staging}/data/standalone-smb"
    local old_config="${smb_config_stage}/previous" old_data="${staging}/previous-smb"
    local recovery_marker="${staging}/keep-smb-recovery"
    container="$(docker ps -a --filter "name=^/${SMB_SERVICE}$" --format '{{.Names}}')"
    if [[ -n "${container}" ]]; then
        [[ "${container}" == "${SMB_SERVICE}" ]] || die "unexpected standalone SMB container"
        running="$(docker container inspect --format '{{.State.Running}}' "${container}")"
        [[ "${running}" == true || "${running}" == false ]] || die "could not determine standalone SMB state"
    fi

    restore_previous() {
        local live="$1" fresh="$2" previous="$3"
        if [[ ! -e "${fresh}" && ! -L "${fresh}" ]]; then
            mv -T -- "${live}" "${fresh}" || return 1
        fi
        if [[ -e "${previous}" ]]; then
            mv -T -- "${previous}" "${live}" || return 1
        fi
    }

    finish_smb_restore() {
        if (( committed )); then
            rm -- "${recovery_marker}"
            return
        fi
        if [[ "${running}" == true ]] && ! docker stop "${container}" >/dev/null; then
            rollback_failed=1
        fi
        if (( ! rollback_failed )); then
            restore_previous "${SMB_DATA}" "${new_data}" "${old_data}" || rollback_failed=1
            restore_previous "/${SMB_CONFIG}" "${new_config}" "${old_config}" || rollback_failed=1
        fi
        if (( rollback_failed )); then
            log "standalone SMB rollback incomplete; recovery files remain in ${staging} and ${smb_config_stage}"
        else
            rm -- "${recovery_marker}"
            if [[ "${running}" == true ]]; then
                docker start "${container}" >/dev/null || log "previous standalone SMB files returned; could not restart its container"
            fi
        fi
    }

    # Keep both staging directories if replacement is interrupted before rollback.
    touch "${recovery_marker}"
    trap finish_smb_restore EXIT
    trap 'exit 129' HUP
    trap 'exit 130' INT
    trap 'exit 143' TERM
    if [[ "${running}" == true ]]; then
        log "stopping standalone SMB to restore its files and accounts"
        docker stop "${container}" >/dev/null
    fi
    [[ ! -e "/${SMB_CONFIG}" ]] || mv -T -- "/${SMB_CONFIG}" "${old_config}"
    [[ ! -e "${SMB_DATA}" ]] || mv -T -- "${SMB_DATA}" "${old_data}"
    mv -T -- "${new_config}" "/${SMB_CONFIG}"
    mv -T -- "${new_data}" "${SMB_DATA}"
    sync -f "/${SMB_CONFIG}"
    sync -f "${SMB_DATA}"
    if [[ "${running}" == true ]]; then
        docker start "${container}" >/dev/null || die "could not start restored standalone SMB"
        [[ "$(docker container inspect --format '{{.State.Running}}' "${container}")" == true ]] \
            || die "restored standalone SMB did not start"
    elif [[ -z "${container}" ]]; then
        log "standalone SMB data restored; provision its container to serve the shares"
    fi
    committed=1
)

run_restore() (
    local name="${1:-}" source
    local -a config_excludes=()
    source="${BACKUP_ROOT}/${name}"
    [[ -n "${name}" && -f "${source}/gitea.tar.gz" ]] || die "no such backup: ${name:-<none>}"
    [[ "${2:-}" == "--yes" ]] || die "this replaces current data; pass --yes to confirm"
    lock_gitea
    # The ordinary application restore must not pair an old plan or TLS set
    # from a legacy config archive with a different live directory database.
    if [[ -e "${DIRECTORY_DATA}" || -L "${DIRECTORY_DATA}" || -e "${source}/directory.tar.gz" ]]; then
        log "application restore only; office directory data and settings will not be restored"
        config_excludes=("${DIRECTORY_EXCLUDES[@]}")
    fi

    # Keep these in subshell scope so EXIT can use them after the function unwinds.
    staging="$(mktemp -d "${STATE_ROOT}/.gitea-restore.XXXXXXXX")"
    current_gitea="${STATE_ROOT}/gitea"
    previous_gitea="${staging}/previous-gitea"
    smb_config_stage=""
    cleanup_restore() {
        if [[ ! -e "${current_gitea}" && ! -L "${current_gitea}" \
            && ( -e "${previous_gitea}" || -L "${previous_gitea}" ) ]]; then
            mv -T -- "${previous_gitea}" "${current_gitea}" \
                || die "Could not return the previous Gitea directory. It remains at ${previous_gitea}."
        fi
        if [[ ! -e "${staging}/keep-smb-recovery" ]]; then
            rm -rf -- "${staging}"
            if [[ -n "${smb_config_stage}" ]]; then rm -rf -- "${smb_config_stage}"; fi
        fi
    }
    trap cleanup_restore EXIT
    trap 'exit 129' HUP
    trap 'exit 130' INT
    trap 'exit 143' TERM
    mkdir "${staging}/data" "${staging}/etc"
    log "staging the Gitea archive"
    tar -xzf "${source}/gitea.tar.gz" -C "${staging}/data"
    local staged_data="${staging}/data/gitea" staged_config="${staging}/etc/smolofis"

    # Test the settings that firstboot and Compose will see after restoring the
    # configuration, including env files and overrides at their original paths.
    cp -a /etc/smolofis "${staging}/etc/"
    if [[ -e "${source}/standalone-smb.tar.gz" || -L "${source}/standalone-smb.tar.gz" ]]; then
        log "staging the standalone SMB archive"
        stage_smb_restore "${source}/standalone-smb.tar.gz"
    fi
    tar -xzf "${source}/config.tar.gz" "${config_excludes[@]}" -C "${staging}"
    [[ -d "${staged_config}" && ! -L "${staged_config}" ]] || die "invalid staged device configuration"
    install -m 0644 /usr/share/smolofis/docker-compose.yml "${staged_config}/docker-compose.yml"
    if ! unshare --mount --propagation private bash -ec '
        mount --bind "$1" /etc/smolofis
        cd /etc/smolofis
        exec docker compose --project-name smolofis config --format json gitea
    ' _ "${staged_config}" | /usr/bin/python3 -I /usr/local/lib/smolofis/gitea_browser.py "${staged_data}"; then
        die "Gitea browser session cleanup failed before the restore changed the live stack."
    fi
    sync -f "${staging}"

    if [[ -n "${smb_config_stage}" ]]; then
        log "restoring standalone SMB configuration, files, and accounts"
        restore_smb
    fi

    log "stopping the services being restored"
    docker stop smolofis-gitea-runner smolofis-gitea smolofis-coolify >/dev/null

    log "restoring device configuration"
    tar -xzf "${source}/config.tar.gz" --exclude="${SMB_CONFIG}" --exclude='etc/smolofis/office-vault-*' "${config_excludes[@]}" -C /

    log "restoring Gitea and Coolify files"
    if [[ -e "${current_gitea}" || -L "${current_gitea}" ]]; then
        mv -T -- "${current_gitea}" "${previous_gitea}"
    fi
    mv -T -- "${staged_data}" "${current_gitea}"
    tar -xzf "${source}/coolify-files.tar.gz" -C "${STATE_ROOT}"

    log "restoring the Coolify database"
    docker exec -i smolofis-coolify-db pg_restore -U coolify -d coolify --clean --if-exists \
        < "${source}/coolify-db.dump"
    # The restored secrets may hold a different password than this database.
    local db_password
    db_password="$(sed -n 's/^POSTGRES_PASSWORD=//p' /etc/smolofis/secrets.env)"
    docker exec smolofis-coolify-db psql -q -U coolify -d coolify \
        -c "ALTER ROLE coolify PASSWORD '${db_password}'"

    restore_app_volumes "${source}/app-volumes.tar.gz"

    log "restarting the stack"
    exec 9>&-
    systemctl restart smolofis-infrastructure.service
    log "restore complete: ${name}"
)

case "${1:-}" in
    run) run_backup ;;
    list) find "${BACKUP_ROOT}" -mindepth 1 -maxdepth 1 -type d -name '20*' -printf '%f\n' 2>/dev/null | sort ;;
    restore) run_restore "${2:-}" "${3:-}" ;;
    office-vault)
        # Run records contention itself. Status is readable during maintenance.
        if [[ ${2:-} != run && ${2:-} != status && ${2:-} != test-alert ]]; then lock_gitea; fi
        exec /usr/bin/python3 -I /usr/local/lib/smolofis/directory-bootstrap.py "$@"
        ;;
    office-list)
        if [[ -d "${STATE_ROOT}/office-backups" ]]; then
            find "${STATE_ROOT}/office-backups" -mindepth 1 -maxdepth 1 -type d -name '20*' -printf '%f\n' | sort
        fi
        ;;
    office-backup)
        [[ $# -eq 1 ]] || die "usage: smolofis-backup office-backup"
        lock_gitea
        exec /usr/bin/python3 -I /usr/local/lib/smolofis/directory-bootstrap.py office-backup
        ;;
    restore-directory|office-restore)
        [[ $# -eq 3 && "$2" =~ ^[0-9]{8}T[0-9]{6}Z$ && "$3" == --yes ]] \
            || die "this replaces office data; use $1 <name> --yes"
        lock_gitea
        exec /usr/bin/python3 -I /usr/local/lib/smolofis/directory-bootstrap.py "$1" "$2" --yes
        ;;
    push) run_push ;;
    push-key) ensure_push_key; cat "${PUSH_KEY}.pub" ;;
    *)
        echo "usage: smolofis-backup run|list|push|push-key|restore <name> --yes|restore-directory <name> --yes" >&2
        echo "       smolofis-backup office-backup|office-list|office-restore <name> --yes" >&2
        echo "       smolofis-backup office-vault {init|list|store|fetch|prune|run|status|test-alert}" >&2
        exit 2
        ;;
esac
