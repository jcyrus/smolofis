#!/usr/bin/env bash
#
# smolofis-admin — per-device admin accounts and LAN lockdown.
#
# Gitea and Coolify both hand their first account to whoever registers first,
# so the appliance claims them before the LAN can. The passwords live in a
# root-only file, which makes console or SSH access the proof of ownership.
#
# Usage:
#   smolofis-admin provision   # run by smolofis-infrastructure.service
#   sudo smolofis-admin show   # print the admin credentials
#   sudo smolofis-admin timezone Asia/Ho_Chi_Minh   # scheduled jobs follow this
#   systemd-ask-password 'Office admin password:' | sudo smolofis-admin console-enroll username
#   sudo smolofis-admin console-status|console-lock
#   sudo smolofis-admin console-lan enable|disable|status   # console over LAN HTTPS via Traefik
#   sudo smolofis-admin web-ca init|issue|renew|status      # the device web CA for LAN HTTPS
#   sudo smolofis-admin domain plan|status|apply [--confirm]|clear [--confirm]
#   sudo smolofis-admin console-audit-init|console-audit-archive
#   sudo smolofis-admin directory-prepare|directory-status
#   sudo smolofis-admin office-files status|render|join|grant-signed-in-read [--confirm]
#   sudo smolofis-admin office-migrate plan|prepare|cutover|rollback [--confirm] [--allow-empty-groups]

set -euo pipefail

readonly LOCAL_AUDIT_BASE="/var/lib/smolofis/local-audit"
readonly ADMIN_ENV="/etc/smolofis/admin.env"
readonly ADMIN_USER="smolofis"
readonly ADMIN_EMAIL="admin@smolofis.local"

log() { printf '[smolofis-admin] %s\n' "$*"; }
die() { printf '[smolofis-admin] ERROR: %s\n' "$*" >&2; exit 1; }

[[ ${EUID} -eq 0 ]] || die "must run as root (use sudo)"

rand_password() { printf '%s%s' "$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')" 'Aa1-'; }

ensure_credentials() {
    [[ -s "${ADMIN_ENV}" ]] && return 0
    log "generating admin credentials"
    (
        umask 077
        cat > "${ADMIN_ENV}" <<EOF
SMOLOFIS_ADMIN_USER=${ADMIN_USER}
SMOLOFIS_ADMIN_EMAIL=${ADMIN_EMAIL}
GITEA_ADMIN_PASSWORD=$(rand_password)
COOLIFY_ADMIN_PASSWORD=$(rand_password)
EOF
    )
}

wait_healthy() {
    local container="$1" status
    for _ in {1..120}; do
        status="$(docker inspect -f '{{.State.Health.Status}}' "${container}" 2>/dev/null || true)"
        [[ "${status}" == "healthy" ]] && return 0
        sleep 5
    done
    log "${container} did not become healthy"
    return 1
}

provision_gitea() {
    local admins
    wait_healthy smolofis-gitea || return 1
    # shellcheck disable=SC1090
    source "${ADMIN_ENV}"
    # Read it all first: under pipefail, grep -q exiting early fails the pipe.
    admins="$(docker exec -u git smolofis-gitea gitea admin user list --admin)" || return 1
    if grep -q "${ADMIN_USER}" <<<"${admins}"; then
        return 0
    fi
    log "creating the Gitea admin account"
    docker exec -u git --env-file "${ADMIN_ENV}" smolofis-gitea sh -c \
        'gitea admin user create --admin --username "$SMOLOFIS_ADMIN_USER" --email "$SMOLOFIS_ADMIN_EMAIL" --password "$GITEA_ADMIN_PASSWORD" --must-change-password=false' \
        >/dev/null
}

# Coolify's ROOT_USER_* seeder requires an email domain with DNS records, so it
# fails silently offline and leaves registration open. This mirrors the seeder
# without that check.
provision_coolify() {
    wait_healthy smolofis-coolify || return 1
    log "claiming the Coolify root account and closing registration"
    local lan_ip domain_pair wildcard_domain="" coolify_fqdn=""
    lan_ip="$(ip -4 route get 1.1.1.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p')"
    if [[ -f /etc/smolofis/domain.json && -f /usr/local/lib/smolofis/domain.py ]]; then
        domain_pair="$(/usr/bin/python3 -I -c 'import sys; sys.path.insert(0, "/usr/local/lib/smolofis"); import domain; cfg = domain.validate_config(domain.read_json(domain.DOMAIN_CONFIG), directory_plan=domain.load_directory_plan()); print("https://" + cfg["base_domain"], "https://" + cfg["services"]["coolify"])' 2>/dev/null || true)"
        if [[ -n "${domain_pair}" ]]; then
            read -r wildcard_domain coolify_fqdn <<<"${domain_pair}"
        fi
    fi
    docker exec --env-file "${ADMIN_ENV}" \
        -e "SMOLOFIS_LAN_IP=${lan_ip}" \
        -e "SMOLOFIS_WILDCARD_DOMAIN=${wildcard_domain}" \
        -e "SMOLOFIS_COOLIFY_FQDN=${coolify_fqdn}" \
        smolofis-coolify php artisan tinker --execute='
        $user = App\Models\User::find(0);
        if (! $user) {
            $user = (new App\Models\User)->forceFill([
                "id" => 0,
                "name" => getenv("SMOLOFIS_ADMIN_USER"),
                "email" => getenv("SMOLOFIS_ADMIN_EMAIL"),
                "password" => Illuminate\Support\Facades\Hash::make(getenv("COOLIFY_ADMIN_PASSWORD")),
            ]);
            $user->save();
            $team = App\Models\Team::find(0);
            if ($team && ! $user->teams()->where("team_id", 0)->exists()) {
                $user->teams()->attach($team, ["role" => "owner"]);
            }
        }
        $custom_fqdn = getenv("SMOLOFIS_COOLIFY_FQDN");
        $instance_attrs = ["is_registration_enabled" => false];
        if ($custom_fqdn) {
            $instance_attrs["fqdn"] = $custom_fqdn;
        }
        App\Models\InstanceSettings::updateOrCreate(["id" => 0], $instance_attrs);
        // Coolify would build app domains from the public IP, which is the router.
        // Respect a configured custom domain; otherwise follow the LAN IP while
        // leaving an operator-chosen domain alone.
        $settings = App\Models\Server::find(0)->settings;
        $custom_wildcard = getenv("SMOLOFIS_WILDCARD_DOMAIN");
        $ip = getenv("SMOLOFIS_LAN_IP");
        if ($custom_wildcard) {
            $settings->wildcard_domain = $custom_wildcard;
            $settings->save();
        } elseif ($ip && (blank($settings->wildcard_domain) || preg_match("#^http://[0-9.]+\.sslip\.io$#", $settings->wildcard_domain))) {
            $settings->wildcard_domain = "http://".$ip.".sslip.io";
            $settings->save();
        }
    ' >/dev/null
}

readonly WEB_CA=/usr/local/lib/smolofis/web_ca.py
readonly WEB_CA_FINGERPRINT=/var/lib/smolofis/web-ca-public/fingerprint.txt

# The tty1 login banner shows the CA fingerprint, so an administrator at the
# machine can confirm what /trust handed out. /etc is rebuilt every boot, and
# smolofis-web-cert.service rewrites this at boot.
web_ca_banner() {
    local issue=/etc/issue.d/50-smolofis-web-ca.issue fp
    if fp="$(grep -Ex '([0-9A-F]{2}:){31}[0-9A-F]{2}' "${WEB_CA_FINGERPRINT}" 2>/dev/null)"; then
        install -d -m 0755 /etc/issue.d
        printf '  trust     http://\\4/trust  --  web CA SHA-256\n            %s\n\n' "${fp}" > "${issue}"
    else
        rm -f "${issue}"
    fi
}

# console_lan enable|disable|status: serve the enrolled console to Traefik for
# LAN HTTPS. The marker is the persistent opt-in; the backend reads it at start
# and smolofis-firstboot keeps the Traefik route in step with it on every boot.
readonly CONSOLE_LAN_MARKER=/etc/smolofis/console-lan
readonly CONSOLE_LAN_ROUTE=/var/lib/smolofis/coolify/proxy/dynamic/smolofis-console.yaml
console_lan() {
    local backend=smolofis-console-preview.service https=smolofis-console-https-preview.service
    case "$1" in
        enable)
            systemctl is-active --quiet smolofis-console-firewall.service \
                || die "smolofis-console-firewall.service is not active; port 8091 would reach the LAN"
            install -o root -g root -m 0600 /dev/null "${CONSOLE_LAN_MARKER}"
            install -D -m 0644 /usr/share/smolofis/traefik/smolofis-console.yaml "${CONSOLE_LAN_ROUTE}"
            ;;
        disable)
            rm -f "${CONSOLE_LAN_MARKER}" "${CONSOLE_LAN_ROUTE}"
            ;;
        status)
            local listening
            listening="$(ss -Hltn 'sport = :8091' | awk '{print $4}' | paste -sd ' ' -)"
            printf 'marker    %s\n' "$([[ -f "${CONSOLE_LAN_MARKER}" ]] && echo present || echo absent)"
            printf 'route     %s\n' "$([[ -f "${CONSOLE_LAN_ROUTE}" ]] && echo installed || echo absent)"
            printf 'firewall  %s\n' "$(systemctl is-active smolofis-console-firewall.service)"
            printf 'backend   %s %s\n' "$(systemctl is-active "${backend}")" "${listening:-not listening}"
            printf 'origins   %s\n' "$(python3 -c 'import json, sys; c = json.load(open(sys.argv[1])); print(" ".join(c.get("origins") or [c.get("origin", "")]))' /etc/smolofis/panel-auth.json 2>/dev/null || echo 'no panel-auth.json')"
            return 0
            ;;
        *) die "usage: smolofis-admin console-lan {enable|disable|status}" ;;
    esac
    # The HTTPS unit is bound to the backend and stops with it.
    if systemctl is-active --quiet "${backend}"; then
        local https_was_active=0
        systemctl is-active --quiet "${https}" && https_was_active=1
        systemctl restart "${backend}"
        [[ ${https_was_active} -eq 0 ]] || systemctl start "${https}"
        log "restarted the console backend"
    fi
    log "LAN console $1d. Origins in /etc/smolofis/panel-auth.json decide which addresses sign-in accepts; run console-enroll after changing them."
}

# Traefik reaches the panel through a Docker bridge. Rules are not persisted, so
# a boot where the stack fails leaves port 8090 open for diagnosis.
close_panel_port() {
    # Coolify recreates the proxy when it first connects, so one look can land in
    # the gap between its stop and start.
    local running=""
    for _ in {1..24}; do
        running="$(docker inspect -f '{{.State.Running}}' coolify-proxy 2>/dev/null || true)"
        [[ "${running}" == "true" ]] && break
        sleep 5
    done
    if [[ "${running}" != "true" ]]; then
        log "Traefik is not running; leaving port 8090 open"
        return 0
    fi
    log "closing port 8090 to the LAN"
    nft -f - <<'EOF'
table inet smolofis
flush table inet smolofis
table inet smolofis {
    chain input {
        type filter hook input priority filter; policy accept;
        tcp dport 8090 iifname { "lo", "docker0", "br-*" } accept
        tcp dport 8090 drop
    }
}
EOF
}

# Removes images shipped by an earlier version and nothing else: a blanket prune
# would also delete images that stopped apps still need.
prune_old_images() {
    local shipped="/usr/share/smolofis/images.txt" record="/var/lib/smolofis/.images-shipped" image
    [[ -f "${shipped}" ]] || return 0
    if [[ -f "${record}" ]]; then
        while read -r image; do
            grep -qxF "${image}" "${shipped}" && continue
            log "removing old image ${image}"
            docker image rm "${image}" >/dev/null 2>&1 || log "keeping ${image}: still in use"
        done < "${record}"
    fi
    cp "${shipped}" "${record}"
}

# The presence of the explicitly provisioned directory opts root recovery into
# auditing. Keep selecting the path if its file disappears, so enrollment fails
# closed. Explicit root environment overrides remain supported for diagnostics.
select_local_audit() {
    if [[ -z "${SMOLOFIS_LOCAL_AUDIT_FILE+x}" && ( -e "${LOCAL_AUDIT_BASE}" || -L "${LOCAL_AUDIT_BASE}" ) ]]; then
        export SMOLOFIS_LOCAL_AUDIT_FILE="${LOCAL_AUDIT_BASE}/events.jsonl"
    fi
}

case "${1:-}" in
    shared-folders-member)
        shift
        exec /usr/bin/python3 -I /usr/local/lib/smolofis/shared-folders-member.py "$@"
        ;;
    directory-prepare|directory-status)
        [[ $# -eq 1 ]] || die "this command takes no additional arguments"
        exec /usr/bin/python3 -I /usr/local/lib/smolofis/directory-bootstrap.py "${1#directory-}"
        ;;
    office-files)
        # grant-signed-in-read is a dry run unless --confirm is given.
        usage="usage: smolofis-admin office-files {status|render|join|grant-signed-in-read [--confirm]}"
        case "$#:${2:-}:${3:-}" in
            2:status:|2:render:|2:join:|2:grant-signed-in-read:|3:grant-signed-in-read:--confirm) ;;
            *) die "${usage}" ;;
        esac
        shift
        exec /usr/bin/python3 -I /usr/local/lib/smolofis/office_files.py "$@"
        ;;
    office-migrate)
        # Every step except plan is a dry run unless --confirm is given.
        [[ $# -ge 2 ]] || die "usage: smolofis-admin office-migrate {plan|prepare|cutover|rollback} [--confirm] [--allow-empty-groups]"
        step="$2"
        shift 2
        flags=()
        for flag in "$@"; do
            case "${step}:${flag}" in
                prepare:--confirm|cutover:--confirm|rollback:--confirm|cutover:--allow-empty-groups) flags+=("${flag}") ;;
                *) die "usage: smolofis-admin office-migrate {plan|prepare|cutover|rollback} [--confirm] [--allow-empty-groups]" ;;
            esac
        done
        case "${step}" in
            plan|prepare|cutover|rollback) ;;
            *) die "usage: smolofis-admin office-migrate {plan|prepare|cutover|rollback} [--confirm] [--allow-empty-groups]" ;;
        esac
        exec /usr/bin/python3 -I /usr/local/lib/smolofis/office_files.py "migrate-${step}" ${flags[@]+"${flags[@]}"}
        ;;
    console-setup-check)
        [[ $# -eq 1 ]] || die "this command takes no additional arguments"
        exec /usr/local/bin/smolofis-panel --console-setup-check
        ;;
    console-job-init|console-job-run|console-job-recover|console-job-list)
        [[ $# -eq 1 ]] || die "this command takes no additional arguments"
        exec /usr/local/bin/smolofis-panel "--operation-${1#console-job-}" /var/lib/smolofis/operations
        ;;
    console-job-status|console-job-offboarding-plan|console-job-offboarding-status|console-job-offboarding-record)
        [[ $# -eq 2 ]] || die "usage: smolofis-admin $1 operation-id"
        exec /usr/local/bin/smolofis-panel "--operation-${1#console-job-}" /var/lib/smolofis/operations "$2"
        ;;
    console-job-offboarding-begin)
        [[ $# -eq 3 || $# -eq 4 ]] || die "usage: smolofis-admin $1 operation-id service [retry-id]"
        exec /usr/local/bin/smolofis-panel --operation-offboarding-begin /var/lib/smolofis/operations "${@:2}"
        ;;
    console-job-offboarding-run)
        [[ $# -eq 3 || $# -eq 4 ]] || die "usage: smolofis-admin $1 operation-id service [retry-id]"
        exec /usr/bin/python3 -I /usr/local/lib/smolofis/offboarding-runner.py dispatch "${@:2}"
        ;;
    console-job-offboarding-sign-out)
        [[ $# -eq 3 || $# -eq 4 ]] && [[ "$3" == --confirm-office-sign-out ]] \
            || die "Office-wide Gitea outage. Usage: smolofis-admin $1 operation-id --confirm-office-sign-out [retry-id]"
        exec /usr/bin/python3 -I /usr/local/lib/smolofis/offboarding-runner.py browser-sign-out "${@:2}"
        ;;
    offboarding-member)
        [[ $# -eq 1 ]] || die "this command takes no additional arguments"
        exec /usr/bin/python3 -I /usr/local/lib/smolofis/offboarding-runner.py smb-member
        ;;
    console-audit-init|console-audit-archive)
        [[ $# -eq 1 ]] || die "this command takes no additional arguments"
        if [[ -n "${SMOLOFIS_LOCAL_AUDIT_FILE+x}" && "${SMOLOFIS_LOCAL_AUDIT_FILE}" != "${LOCAL_AUDIT_BASE}/events.jsonl" ]]; then
            die "audit maintenance uses the standard local log; unset SMOLOFIS_LOCAL_AUDIT_FILE or use the panel CLI for a custom path"
        fi
        if [[ "$1" == console-audit-init ]]; then
            exec /usr/local/bin/smolofis-panel --auth-audit-init "${LOCAL_AUDIT_BASE}"
        fi
        exec /usr/local/bin/smolofis-panel --auth-audit-archive "${LOCAL_AUDIT_BASE}/events.jsonl" "${LOCAL_AUDIT_BASE}/archives"
        ;;
    web-ca)
        [[ $# -eq 2 ]] || die "usage: smolofis-admin web-ca {init|issue|renew|status}"
        case "$2" in
            init) python3 -I "${WEB_CA}" init && python3 -I "${WEB_CA}" issue ;;
            issue|renew|status) python3 -I "${WEB_CA}" "$2" ;;
            *) die "usage: smolofis-admin web-ca {init|issue|renew|status}" ;;
        esac
        web_ca_banner
        exit 0
        ;;
    domain)
        [[ $# -ge 2 ]] || die "usage: smolofis-admin domain {plan|status|apply [--confirm]|clear [--confirm]}"
        sub="$2"
        shift 2
        case "${sub}" in
            plan|status)
                [[ $# -eq 0 ]] || die "usage: smolofis-admin domain ${sub}"
                ;;
            apply|clear)
                [[ $# -eq 0 || ( $# -eq 1 && "$1" == "--confirm" ) ]] \
                    || die "usage: smolofis-admin domain ${sub} [--confirm]"
                ;;
            *) die "usage: smolofis-admin domain {plan|status|apply [--confirm]|clear [--confirm]}" ;;
        esac
        exec /usr/bin/python3 -I /usr/local/lib/smolofis/domain.py "${sub}" "$@"
        ;;
    console-lan)
        [[ $# -eq 2 ]] || die "usage: smolofis-admin console-lan {enable|disable|status}"
        console_lan "$2"
        exit $?
        ;;
    console-access-check)
        [[ $# -eq 1 ]] || die "this command takes no additional arguments"
        exec /usr/local/bin/smolofis-panel --console-access-check \
            /etc/smolofis/panel-auth.json /etc/smolofis/panel-enrollment.json
        ;;
    console-enroll)
        [[ $# -eq 2 ]] || die "usage: smolofis-admin console-enroll username (password on stdin)"
        select_local_audit
        exec /usr/local/bin/smolofis-panel --auth-enroll \
            /etc/smolofis/panel-auth.json /etc/smolofis/panel-enrollment.json "$2"
        ;;
    console-operation-list)
        [[ $# -eq 1 ]] || die "this command takes no additional arguments"
        select_local_audit
        exec /usr/local/bin/smolofis-panel --auth-operation-list
        ;;
    console-operation-status)
        [[ $# -eq 2 ]] || die "usage: smolofis-admin console-operation-status operation-id"
        select_local_audit
        exec /usr/local/bin/smolofis-panel --auth-operation-status /etc/smolofis/panel-enrollment.json "$2"
        ;;
    console-status|console-lock)
        [[ $# -eq 1 ]] || die "this command takes no additional arguments"
        select_local_audit
        exec /usr/local/bin/smolofis-panel "--auth-${1#console-}" /etc/smolofis/panel-enrollment.json
        ;;
    provision)
        # The firewall goes first: a slow or failing service must not leave it open.
        close_panel_port
        ensure_credentials
        failed=0
        provision_gitea || { log "could not claim the Gitea admin account"; failed=1; }
        provision_coolify || { log "could not claim the Coolify admin account"; failed=1; }
        prune_old_images || log "could not prune old images"
        [[ ${failed} -eq 0 ]] || die "lockdown incomplete"
        log "lockdown complete"
        ;;
    show)
        [[ -s "${ADMIN_ENV}" ]] || die "no credentials yet; the stack has not finished its first start"
        # shellcheck disable=SC1090
        source "${ADMIN_ENV}"
        echo "Initial logins. If a password was changed in the app, these no longer apply."
        printf 'Gitea    (port 3000)  %s / %s\n' "${SMOLOFIS_ADMIN_USER}" "${GITEA_ADMIN_PASSWORD}"
        printf 'Coolify  (port 8000)  %s / %s\n' "${SMOLOFIS_ADMIN_EMAIL}" "${COOLIFY_ADMIN_PASSWORD}"
        if [[ -s "${WEB_CA_FINGERPRINT}" ]]; then
            printf 'Web CA   SHA-256      %s (compare with http://<this server>/trust)\n' "$(cat "${WEB_CA_FINGERPRINT}")"
        fi
        ;;
    timezone)
        zone="${2:-}"
        [[ -n "${zone}" && -f "/usr/share/zoneinfo/${zone}" ]] \
            || die "unknown time zone '${zone}' (for example Asia/Ho_Chi_Minh)"
        printf '%s\n' "${zone}" > /etc/smolofis/timezone
        ln -sf "/usr/share/zoneinfo/${zone}" /etc/localtime
        systemctl daemon-reload
        log "time zone is ${zone}; nightly backups now run around 03:00 local time"
        ;;
    *)
        echo "usage: smolofis-admin provision|show|timezone <zone>|directory-prepare|directory-status|console-enroll <username>|console-status|console-lock|console-operation-status <operation-id>|console-operation-list|console-job-init|console-job-run|console-job-status <operation-id>|console-job-list|console-job-recover|console-access-check|console-setup-check|console-audit-init|console-audit-archive|console-lan <enable|disable|status>|web-ca <init|issue|renew|status>|domain <plan|status|apply|clear>" >&2
        echo "       smolofis-admin console-job-offboarding-{plan,status,record} <operation-id>" >&2
        echo "       smolofis-admin console-job-offboarding-begin <operation-id> <smb|gitea> [retry-id]" >&2
        echo "       smolofis-admin console-job-offboarding-run <operation-id> <smb|gitea> [retry-id]" >&2
        echo "       smolofis-admin console-job-offboarding-sign-out <operation-id> --confirm-office-sign-out [retry-id]" >&2
        echo "       smolofis-admin shared-folders-member {inventory|create|set-access|unshare|backup|backups|restore}" >&2
        echo "       smolofis-admin office-files {status|render|join|grant-signed-in-read [--confirm]}|office-migrate {plan|prepare|cutover|rollback} [--confirm]" >&2
        exit 2
        ;;
esac
