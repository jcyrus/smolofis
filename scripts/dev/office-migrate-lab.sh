#!/usr/bin/env bash
#
# office-migrate-lab.sh — prove the migration from the standalone file server
# to the directory-backed office file service, on any Docker host (OrbStack
# on macOS included).
#
# The standalone server is shaped like a real appliance's: one shared
# "office" login, an encrypted Office share limited to one client host, and a
# guest-readable Public share that only "office" can write. It serves from the
# address the member takes over.
#
# Checks:
#   - migrate-prepare creates and approves the groups, stages the config and
#     joins, while the standalone server keeps serving
#   - migrate-cutover refuses while the groups are empty
#   - after people are added, cutover serves the same share names from the
#     same address: editors write, viewers read files that existed before the
#     migration, outsiders are refused, guests read Public
#   - migrate-rollback brings the standalone server and its "office" login
#     back and restores file modes and ACLs exactly
#   - a second cutover succeeds after a rollback
#   - cutover takes the console out of standalone Office mode and records the
#     Office viewer and editor groups for People; rollback puts it back
#   - signed-in people who are not Public Editors read Public, old files and
#     new, and cannot write it
#   - office-files grant-signed-in-read gives Domain Users read on existing
#     Public files that lack it, and leaves other entries and the mask alone
#
# Usage:
#   scripts/dev/office-migrate-lab.sh        # run every check, clean up
#   scripts/dev/office-migrate-lab.sh keep   # leave the lab running
#   scripts/dev/office-migrate-lab.sh down   # remove a kept lab

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/../.." && pwd)"
readonly LAB=/var/lib/smolofis-office-migrate-lab
readonly NET=smolofis-office-mlab SUBNET=172.30.78.0/24
readonly DC_IP=172.30.78.10 FILES_IP=172.30.78.20 OUTSIDE_IP=172.30.78.30
readonly REALM=OFFICE.SMOLOFIS.TEST DOMAIN=office.smolofis.test SHORT=SMOLOFIS
readonly ADMIN_PASS='Lab-Admin-Passw0rd!' USER_PASS='Lab-User-Passw0rd!' OFFICE_PASS='Shared-Office-Passw0rd!'
readonly MEMBER_IMAGE=smolofis-office-files:lab DC_IMAGE=smolofis-office-lab-dc
readonly CTL_IMAGE=smolofis-office-lab-ctl STANDALONE_IMAGE=smolofis-office-standalone:lab
readonly DC=smolofis-office-mlab-dc OUTSIDE=smolofis-office-mlab-outside STANDALONE=smolofis-standalone-smb

log()  { printf '\033[1;32m[migrate-lab]\033[0m %s\n' "$*"; }
pass() { printf '\033[1;32m[migrate-lab] PASS\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31m[migrate-lab] FAIL:\033[0m %s\n' "$*" >&2; exit 1; }

lab_container() {
    grep -qx "${NET}" <<<"$(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}}{{end}}' "$1" 2>/dev/null)"
}

down() {
    # Both names match production containers; remove them only when they are this lab's.
    local name
    for name in smolofis-office-files "${STANDALONE}"; do
        if lab_container "${name}"; then docker rm -f "${name}" >/dev/null 2>&1 || true; fi
    done
    docker rm -f "${DC}" "${OUTSIDE}" >/dev/null 2>&1 || true
    docker network rm "${NET}" >/dev/null 2>&1 || true
    docker run --rm -v /var/lib:/host-lib debian:trixie-slim rm -rf /host-lib/smolofis-office-migrate-lab
}

if [[ "${1:-}" == "down" ]]; then
    down
    log "lab removed"
    exit 0
fi
KEEP=0
[[ "${1:-}" == "keep" ]] && KEEP=1
command -v docker >/dev/null || die "docker is required"
# The lab reuses the production container name, so never touch a real one.
for name in smolofis-office-files "${STANDALONE}"; do
    if docker inspect "${name}" >/dev/null 2>&1 && ! lab_container "${name}"; then
        die "a ${name} container outside this lab exists on this Docker host"
    fi
done
down
[[ ${KEEP} -eq 1 ]] || trap down EXIT

log "building images"
docker build -q -t "${MEMBER_IMAGE}" -f "${REPO_ROOT}/scripts/shares/OfficeFiles.Dockerfile" \
    "${REPO_ROOT}/scripts/shares" >/dev/null
docker build -q -t "${DC_IMAGE}" -f "${REPO_ROOT}/scripts/shares/OfficeLabDirectory.Dockerfile" \
    "${REPO_ROOT}/scripts/shares" >/dev/null
docker build -q -t "${STANDALONE_IMAGE}" -f "${REPO_ROOT}/scripts/shares/Office.Dockerfile" \
    "${REPO_ROOT}/scripts/shares" >/dev/null
docker build -q -t "${CTL_IMAGE}" - >/dev/null <<'EOF'
FROM docker:cli
RUN apk add --no-cache python3
EOF
docker network create --subnet "${SUBNET}" "${NET}" >/dev/null

# host <command>: run a shell command against the lab tree on the Docker host.
host() { docker run --rm -i -v /var/lib:/host-lib -w /host-lib/smolofis-office-migrate-lab debian:trixie-slim sh -ec "$1"; }

log "writing an appliance-shaped standalone server under ${LAB}"
host 'mkdir -p etc/standalone-smb data/directory data/standalone-smb/office/Projects data/standalone-smb/public
      cat > data/directory/bootstrap-admin.secret; chmod 0600 data/directory/bootstrap-admin.secret' <<<"${ADMIN_PASS}"
host 'cat > etc/directory-plan.json' <<EOF
{"version":1,"dns_domain":"${DOMAIN}","short_domain":"${SHORT}","hostname":"smolofis-dc","address":"${DC_IP}","forwarder":null,"bind_loopback":false}
EOF
host 'cat > etc/standalone-smb/smb.conf' <<EOF
[global]
    server role = standalone server
    interfaces = 127.0.0.1 ${FILES_IP}
    bind interfaces only = yes
    disable netbios = yes
    map to guest = Bad User
    guest account = public-reader
    hosts deny = ALL EXCEPT 127.0.0.1 172.30.78.0/255.255.255.0

[Office]
    path = /shares/office
    valid users = office
    read only = no
    smb encrypt = required
    hosts allow = 127.0.0.1 ${DC_IP}

[Public]
    path = /shares/public
    guest ok = yes
    read only = yes
    write list = office
EOF

start_standalone_fixture() {
    docker run -d --name "${STANDALONE}" --restart unless-stopped --network "${NET}" --ip "${FILES_IP}" \
        -v "${LAB}/etc/standalone-smb:/config" -v "${LAB}/data/standalone-smb/office:/shares/office" \
        -v "${LAB}/data/standalone-smb/public:/shares/public" --entrypoint sh "${STANDALONE_IMAGE}" -ec '
            id office >/dev/null 2>&1 || useradd -M office
            id public-reader >/dev/null 2>&1 || useradd -M public-reader
            chown office /shares/office /shares/office/Projects /shares/public
            printf "%s\n%s\n" "$1" "$1" | smbpasswd -c /config/smb.conf -s -a office >/dev/null
            exec smbd -s /config/smb.conf -F --no-process-group --debug-stdout' sh "${OFFICE_PASS}" >/dev/null
}
start_standalone_fixture

log "provisioning the directory (${REALM})"
docker run -d --name "${DC}" --hostname smolofis-dc --cap-add SYS_ADMIN --network "${NET}" --ip "${DC_IP}" \
    -e LAB_REALM="${REALM}" -e LAB_DOMAIN="${SHORT}" -e LAB_HOST_IP="${DC_IP}" \
    -v "${LAB}/data/directory/bootstrap-admin.secret:/run/admin.secret:ro" "${DC_IMAGE}" >/dev/null
for _ in $(seq 1 90); do docker exec "${DC}" samba-tool user list >/dev/null 2>&1 && break; sleep 2; done
for user in alice rita oscar; do docker exec "${DC}" samba-tool user create "${user}" "${USER_PASS}" >/dev/null; done
docker run -d --name "${OUTSIDE}" --network "${NET}" --ip "${OUTSIDE_IP}" --entrypoint sleep "${DC_IMAGE}" infinity >/dev/null

# smb <client> <share> <who> <smbclient command>; who is a directory user, "office" or "guest".
smb() {
    local client=$1 share=$2 who=$3 command=$4 auth
    case "${who}" in
        guest) auth=(-N) ;;
        office) auth=(-U "office%${OFFICE_PASS}" --option='client smb encrypt=desired') ;;
        *) auth=(-U "${SHORT}\\${who}%${USER_PASS}" --option='client smb encrypt=desired') ;;
    esac
    docker exec -w /tmp "${client}" smbclient "//${FILES_IP}/${share}" "${auth[@]}" -c "${command}" 2>&1
}
expect_ok() { local out; out=$(smb "$@") || die "$* failed: ${out}"; }
expect_denied() {
    local out
    if out=$(smb "$@"); then die "$* was allowed: ${out}"; fi
    grep -Eq 'NT_STATUS_(ACCESS_DENIED|LOGON_FAILURE|BAD_NETWORK_NAME|NETWORK_ACCESS_DENIED|OBJECT_NAME_NOT_FOUND)' <<<"${out}" \
        || die "$* failed for an unexpected reason: ${out}"
}
for _ in $(seq 1 30); do smb "${DC}" Office office ls >/dev/null && break; sleep 1; done

docker exec "${DC}" sh -c 'echo "before the migration" > /tmp/old.txt; echo "public before" > /tmp/pub.txt; echo probe > /tmp/probe.txt; echo new > /tmp/new.txt'
expect_ok "${DC}" Office office 'put /tmp/old.txt old.txt; cd Projects; put /tmp/old.txt plan.txt'
expect_ok "${DC}" Public office 'put /tmp/pub.txt notice.txt'
expect_ok "${DC}" Public guest 'get notice.txt /tmp/n.txt'
# Keep Office private to its owner, so viewers can read old files only through
# the group grants the cutover adds.
host 'chmod -R o-rwx data/standalone-smb/office'
# Like the appliance, Public belongs to the standalone guest account's group
# and gives "other" nothing, so after cutover guests read only through the
# guest entry the cutover adds.
docker exec "${STANDALONE}" sh -ec 'chgrp -R public-reader /shares/public; chmod -R g+rX,o-rwx /shares/public; chmod g+s /shares/public'
expect_ok "${DC}" Public guest 'get notice.txt /tmp/n2.txt'
pass "standalone server serves Office to the shared office login and Public to guests"

office_files() { local command=$1; shift; docker run --rm -v /var/run/docker.sock:/var/run/docker.sock \
    -v "${LAB}:${LAB}" -v "${REPO_ROOT}/scripts/shares:/src:ro" \
    -e SMOLOFIS_ETC="${LAB}/etc" -e SMOLOFIS_DATA="${LAB}/data" \
    -e SMOLOFIS_OFFICE_FILES_IMAGE="${MEMBER_IMAGE}" -e SMOLOFIS_OFFICE_FILES_NETWORK="${NET}" \
    -e SMOLOFIS_OFFICE_FILES_CONTROL=detached -e SMOLOFIS_SAMBA_TOOL="docker exec ${DC} samba-tool" \
    "${CTL_IMAGE}" python3 -I /src/office_files.py "${command}" "$@"; }
# Modes, owners and POSIX ACLs of everything in the shares, one comparable line each.
snapshot() { docker run --rm --entrypoint sh -v "${LAB}/data/standalone-smb:/s:ro" -w /s "${MEMBER_IMAGE}" -ec '
    find . -exec stat -c "%n mode=%a uid=%u" {} +
    find . -exec sh -c "for f; do printf \"%s acl=%s\n\" \"\$f\" \"\$(getfacl -cp \"\$f\" | paste -sd, -)\"; done" sh {} +' | sort; }

dry=$(office_files migrate-prepare) || die "migrate-prepare dry run failed"
python3 -c 'import json,sys; r=json.load(sys.stdin); assert r["confirmed"] is False and r["groups_to_create"] == ["Office Editors","Office Viewers","Public Editors"], r' <<<"${dry}" \
    || die "the prepare dry run did not plan the three groups: ${dry}"
host '! test -e etc/office-files.pending.json' || die "the dry run wrote the pending config"
office_files migrate-prepare --confirm >/dev/null 2>"${TMPDIR:-/tmp}/migrate-lab.log" \
    || { cat "${TMPDIR:-/tmp}/migrate-lab.log" >&2; die "migrate-prepare failed"; }
host 'test -s etc/office-files.pending.json && test -s etc/managed-groups.json && ! test -e etc/office-files.json' \
    || die "prepare did not stage the config and approve the groups"
[[ "$(host "grep -Eo '[a-f0-9]{32}' etc/managed-groups.json | sort -u | wc -l")" == 3 ]] \
    || die "managed-groups.json does not list the three groups"
docker exec "${DC}" samba-tool computer show SMOLOFIS-FILES >/dev/null || die "the member has no machine account"
expect_ok "${DC}" Office office 'get old.txt /tmp/still.txt'
pass "migrate-prepare created and approved the groups, staged the config and joined; the standalone server still serves"

if office_files migrate-cutover --confirm >/dev/null 2>"${TMPDIR:-/tmp}/migrate-lab.log"; then
    die "cutover went ahead with empty groups"
fi
grep -q 'nobody' "${TMPDIR:-/tmp}/migrate-lab.log" || die "cutover refused for an unexpected reason: $(cat "${TMPDIR:-/tmp}/migrate-lab.log")"
expect_ok "${DC}" Office office 'ls'
pass "cutover refuses while the groups are empty, and changes nothing"

# The console's People page makes these membership changes on the appliance.
docker exec "${DC}" samba-tool group addmembers "Office Editors" alice >/dev/null
docker exec "${DC}" samba-tool group addmembers "Public Editors" alice >/dev/null
docker exec "${DC}" samba-tool group addmembers "Office Viewers" rita >/dev/null
before=$(snapshot)
# The appliance console runs in standalone Office mode before the migration.
host 'install -m 0600 /dev/null etc/office-permissions'
# managed-groups.json form of a directory group's objectGUID.
group_guid() { docker exec "${DC}" samba-tool group show "$1" --attributes=objectGUID \
    | awk '/^objectGUID:/ {print $2}' | python3 -c 'import sys,uuid; print(uuid.UUID(sys.stdin.read().strip()).bytes_le.hex())'; }
expected_groups=$(printf '{"version": 1, "reader": "%s", "writer": "%s"}' \
    "$(group_guid 'Office Viewers')" "$(group_guid 'Office Editors')")
check_console_member() {
    host '! test -e etc/office-permissions' || die "cutover left the console in standalone Office mode"
    python3 -c 'import json,sys; assert json.loads(sys.argv[1]) == json.loads(sys.argv[2]), sys.argv[1:]' \
        "$(host 'cat etc/office-groups.json')" "${expected_groups}" \
        || die "office-groups.json does not name the Office Viewers and Editors groups"
}

check_member() {
    expect_ok "${DC}" Office alice 'get old.txt /tmp/a.txt; put /tmp/new.txt new.txt; cd Projects; put /tmp/new.txt by-alice.txt; get plan.txt /tmp/p.txt'
    expect_ok "${DC}" Office rita 'get old.txt /tmp/r1.txt; get new.txt /tmp/r2.txt; cd Projects; get plan.txt /tmp/r3.txt; get by-alice.txt /tmp/r4.txt'
    expect_denied "${DC}" Office rita 'put /tmp/probe.txt rita.txt'
    expect_denied "${DC}" Office rita 'cd Projects; put /tmp/probe.txt rita.txt'
    expect_denied "${DC}" Office oscar 'ls'
    expect_denied "${OUTSIDE}" Office alice 'ls'
    expect_denied "${DC}" Office office 'ls'
    expect_ok "${DC}" Public guest 'get notice.txt /tmp/g1.txt'
    expect_ok "${DC}" Public alice 'put /tmp/new.txt from-alice.txt'
    expect_ok "${DC}" Public guest 'get from-alice.txt /tmp/g2.txt'
    expect_denied "${DC}" Public guest 'put /tmp/probe.txt guest.txt'
    # Signing in makes rita herself, not the guest: she reads Public as a directory account.
    expect_ok "${DC}" Public rita 'get notice.txt /tmp/r5.txt; get from-alice.txt /tmp/r6.txt'
    expect_denied "${DC}" Public rita 'put /tmp/probe.txt rita.txt'
}

result=$(office_files migrate-cutover --confirm 2>"${TMPDIR:-/tmp}/migrate-lab.log") \
    || { cat "${TMPDIR:-/tmp}/migrate-lab.log" >&2; docker logs --tail 30 smolofis-office-files >&2 || true; die "cutover failed"; }
grep -q '"state": "completed"' <<<"${result}" || die "cutover did not complete: ${result}"
[[ "$(docker inspect -f '{{.State.Running}} {{.HostConfig.RestartPolicy.Name}}' "${STANDALONE}")" == "false no" ]] \
    || die "the standalone server is still running or would restart"
host 'test -s etc/office-files.json && ! test -e etc/office-files.pending.json' || die "cutover did not move the config into place"
check_member
check_console_member
pass "cutover: same address and share names; alice writes, rita reads files from before the migration, oscar, other hosts and the old office login are refused, guests read Public"
pass "cutover took the console out of standalone Office mode and recorded the Office groups for People"

result=$(office_files migrate-rollback --confirm 2>"${TMPDIR:-/tmp}/migrate-lab.log") \
    || { cat "${TMPDIR:-/tmp}/migrate-lab.log" >&2; die "rollback failed"; }
[[ "$(docker inspect -f '{{.State.Running}} {{.HostConfig.RestartPolicy.Name}}' "${STANDALONE}")" == "true unless-stopped" ]] \
    || die "rollback did not restore the standalone server and its restart policy"
docker inspect smolofis-office-files >/dev/null 2>&1 && die "the member is still running after rollback"
for _ in $(seq 1 30); do smb "${DC}" Office office ls >/dev/null && break; sleep 1; done
expect_ok "${DC}" Office office 'get old.txt /tmp/back.txt'
expect_ok "${DC}" Public guest 'get notice.txt /tmp/back2.txt'
# Files created through the member stay; compare only what existed before.
after=$(snapshot)
missing=$(comm -23 <(sort <<<"${before}") <(sort <<<"${after}"))
[[ -z "${missing}" ]] || die "rollback did not restore modes and ACLs exactly:"$'\n'"${missing}"
host 'test -f etc/office-permissions && ! test -s etc/office-permissions && test "$(stat -c %a etc/office-permissions)" = 600 && ! test -e etc/office-groups.json' \
    || die "rollback did not return the console to standalone Office mode"
pass "rollback: the standalone server and the office login are back, and modes and ACLs match the pre-cutover snapshot"

office_files migrate-cutover --confirm >/dev/null 2>"${TMPDIR:-/tmp}/migrate-lab.log" \
    || { cat "${TMPDIR:-/tmp}/migrate-lab.log" >&2; die "the second cutover failed"; }
check_member
check_console_member
pass "a second cutover after a rollback serves the same access"

# A share migrated before signed-in people got read access on guest-read
# shares has files without the Domain Users entry, like the founder's Public.
# The administrator also took Public Editors off this file; the grant must
# not put it back or widen the mask.
member() { docker exec smolofis-office-files "$@"; }
gid_of() { member getent group "$1" | cut -d: -f3; }
users_gid=$(gid_of 'Domain Users')
editors_gid=$(gid_of 'Public Editors')
[[ -n "${users_gid}" && -n "${editors_gid}" ]] || die "the member cannot resolve Domain Users or Public Editors"
member setfacl -x "g:${users_gid},g:${editors_gid}" /shares/public/notice.txt
mask_before=$(member getfacl -cpn /shares/public/notice.txt | grep '^mask::')
expect_denied "${DC}" Public rita 'get notice.txt /tmp/r7.txt'
dry=$(office_files grant-signed-in-read) || die "the grant-signed-in-read dry run failed"
grep -q '"confirmed": false' <<<"${dry}" || die "the dry run did not report a dry run: ${dry}"
expect_denied "${DC}" Public rita 'get notice.txt /tmp/r7.txt'
office_files grant-signed-in-read --confirm >/dev/null 2>"${TMPDIR:-/tmp}/migrate-lab.log" \
    || { cat "${TMPDIR:-/tmp}/migrate-lab.log" >&2; die "grant-signed-in-read failed"; }
expect_ok "${DC}" Public rita 'get notice.txt /tmp/r7.txt'
acl=$(member getfacl -cpn /shares/public/notice.txt)
grep -Eq "^group:${users_gid}:r-[-x]$" <<<"${acl}" || die "the grant did not give Domain Users read: ${acl}"
if grep -q "^group:${editors_gid}:" <<<"${acl}"; then die "the grant put back an entry the administrator removed: ${acl}"; fi
[[ "$(grep '^mask::' <<<"${acl}")" == "${mask_before}" ]] || die "the grant changed the mask: ${acl}"
member setfacl -m "g:${editors_gid}:rw-" /shares/public/notice.txt
check_member
pass "grant-signed-in-read gives Domain Users read on existing Public files only where missing, while the member serves"

log "all checks passed"
[[ ${KEEP} -eq 1 ]] && log "lab kept running; remove it with: scripts/dev/office-migrate-lab.sh down"
exit 0
