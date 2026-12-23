#!/usr/bin/env bash
#
# office-files-lab.sh — prove the office file service against a disposable
# Samba AD directory, on any Docker host (OrbStack on macOS included).
#
# It runs scripts/shares/office_files.py unchanged inside a controller
# container that shares the Docker socket, so join, render and run use the
# production code paths. Lab state lives under /var/lib/smolofis-office-lab on
# the Docker host (inside the OrbStack VM on macOS), where POSIX ACLs work.
#
# Checks:
#   - the member joins the directory with the bootstrap administrator secret
#   - Office: editors read and write, viewers read only, outsiders are denied,
#     a client outside the share's host list is refused, and SMB encryption
#     is required
#   - Public: guests read, including files editors create; editors write;
#     guests cannot write
#   - files an editor creates inherit group access for viewers
#   - after the member stops, it serves again from saved state without a new join
#
# Usage:
#   scripts/dev/office-files-lab.sh        # build, run every check, clean up
#   scripts/dev/office-files-lab.sh keep   # leave the lab running afterwards
#   scripts/dev/office-files-lab.sh down   # remove a kept lab

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" >/dev/null 2>&1 && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/../.." && pwd)"
readonly LAB=/var/lib/smolofis-office-lab
readonly NET=smolofis-office-lab
readonly SUBNET=172.30.77.0/24
readonly DC_IP=172.30.77.10 MEMBER_IP=172.30.77.20 OUTSIDE_IP=172.30.77.30
readonly REALM=OFFICE.SMOLOFIS.TEST DOMAIN=office.smolofis.test SHORT=SMOLOFIS
readonly ADMIN_PASS='Lab-Admin-Passw0rd!' USER_PASS='Lab-User-Passw0rd!'
readonly MEMBER_IMAGE=smolofis-office-files:lab DC_IMAGE=smolofis-office-lab-dc CTL_IMAGE=smolofis-office-lab-ctl

log()  { printf '\033[1;32m[office-lab]\033[0m %s\n' "$*"; }
pass() { printf '\033[1;32m[office-lab] PASS\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31m[office-lab] FAIL:\033[0m %s\n' "$*" >&2; exit 1; }

down() {
    docker rm -f smolofis-office-files smolofis-office-lab-run smolofis-office-lab-dc \
        smolofis-office-lab-outside >/dev/null 2>&1 || true
    docker network rm "${NET}" >/dev/null 2>&1 || true
    # The lab tree lives on the Docker host, so remove it through a container.
    docker run --rm -v /var/lib:/host-lib debian:trixie-slim rm -rf /host-lib/smolofis-office-lab
}

if [[ "${1:-}" == "down" ]]; then
    down
    log "lab removed"
    exit 0
fi
KEEP=0
[[ "${1:-}" == "keep" ]] && KEEP=1

command -v docker >/dev/null || die "docker is required"
down
[[ ${KEEP} -eq 1 ]] || trap down EXIT

log "building images"
docker build -q -t "${MEMBER_IMAGE}" -f "${REPO_ROOT}/scripts/shares/OfficeFiles.Dockerfile" \
    "${REPO_ROOT}/scripts/shares" >/dev/null
docker build -q -t "${DC_IMAGE}" -f "${REPO_ROOT}/scripts/shares/OfficeLabDirectory.Dockerfile" \
    "${REPO_ROOT}/scripts/shares" >/dev/null
docker build -q -t "${CTL_IMAGE}" - >/dev/null <<'EOF'
FROM docker:cli
RUN apk add --no-cache python3
EOF

docker network create --subnet "${SUBNET}" "${NET}" >/dev/null

log "writing appliance-style configuration under ${LAB}"
docker run --rm -i -v /var/lib:/host-lib debian:trixie-slim sh -ec '
    root=/host-lib/smolofis-office-lab
    mkdir -p "$root/etc" "$root/data/directory" "$root/data/standalone-smb/office" "$root/data/standalone-smb/public"
    cat > "$root/data/directory/bootstrap-admin.secret"
    chmod 0600 "$root/data/directory/bootstrap-admin.secret"
    echo "public notice" > "$root/data/standalone-smb/public/notice.txt"
' <<<"${ADMIN_PASS}"

log "provisioning a disposable directory (${REALM})"
# Provisioning writes security.NTACL extended attributes, which need CAP_SYS_ADMIN.
docker run -d --name smolofis-office-lab-dc --hostname smolofis-dc --cap-add SYS_ADMIN \
    --network "${NET}" --ip "${DC_IP}" \
    -e LAB_REALM="${REALM}" -e LAB_DOMAIN="${SHORT}" -e LAB_HOST_IP="${DC_IP}" \
    -v "${LAB}/data/directory/bootstrap-admin.secret:/run/admin.secret:ro" \
    "${DC_IMAGE}" >/dev/null
for _ in $(seq 1 90); do
    docker exec smolofis-office-lab-dc samba-tool user list >/dev/null 2>&1 && break
    sleep 2
done
docker exec smolofis-office-lab-dc samba-tool user list >/dev/null 2>&1 || {
    docker logs --tail 40 smolofis-office-lab-dc >&2
    die "the lab directory did not start"
}

dc() { docker exec smolofis-office-lab-dc "$@" >/dev/null; }
for group in "Office Editors" "Office Viewers" "Public Editors"; do
    dc samba-tool group add "${group}"
done
for user in alice rita oscar; do
    dc samba-tool user create "${user}" "${USER_PASS}"
done
dc samba-tool group addmembers "Office Editors" alice
dc samba-tool group addmembers "Public Editors" alice
dc samba-tool group addmembers "Office Viewers" rita
pass "directory has alice (editor), rita (viewer) and oscar (no access)"

docker run --rm -i -v /var/lib:/host-lib debian:trixie-slim sh -ec \
    'cat > /host-lib/smolofis-office-lab/etc/directory-plan.json' <<EOF
{"version":1,"dns_domain":"${DOMAIN}","short_domain":"${SHORT}","hostname":"smolofis-dc","address":"${DC_IP}","forwarder":null,"bind_loopback":false}
EOF
docker run --rm -i -v /var/lib:/host-lib debian:trixie-slim sh -ec \
    'cat > /host-lib/smolofis-office-lab/etc/office-files.json' <<EOF
{"version":1,"address":"${MEMBER_IP}","netbios_name":"SMOLOFIS-FILES",
 "allowed_networks":["${SUBNET}"],
 "shares":[
  {"name":"Office","path":"${LAB}/data/standalone-smb/office","read_group":"Office Viewers",
   "write_group":"Office Editors","encrypt":true,"hosts":["${DC_IP}"]},
  {"name":"Public","path":"${LAB}/data/standalone-smb/public","read_group":null,
   "write_group":"Public Editors","guest_read":true,"encrypt":false}]}
EOF

office_files() { local command=$1; shift; docker run --rm "$@" -v /var/run/docker.sock:/var/run/docker.sock \
    -v "${LAB}:${LAB}" -v "${REPO_ROOT}/scripts/shares:/src:ro" \
    -e SMOLOFIS_ETC="${LAB}/etc" -e SMOLOFIS_DATA="${LAB}/data" \
    -e SMOLOFIS_OFFICE_FILES_IMAGE="${MEMBER_IMAGE}" -e SMOLOFIS_OFFICE_FILES_NETWORK="${NET}" \
    "${CTL_IMAGE}" python3 -I /src/office_files.py "${command}"; }

office_files render >/dev/null || die "render failed"
office_files join >/dev/null 2>"${TMPDIR:-/tmp}/office-lab-join.log" || {
    cat "${TMPDIR:-/tmp}/office-lab-join.log" >&2
    die "the member could not join the directory"
}
pass "member joined the directory through office_files.py join"

start_member() {
    docker rm -f smolofis-office-lab-run >/dev/null 2>&1 || true
    docker run -d --name smolofis-office-lab-run -v /var/run/docker.sock:/var/run/docker.sock \
        -v "${LAB}:${LAB}" -v "${REPO_ROOT}/scripts/shares:/src:ro" \
        -e SMOLOFIS_ETC="${LAB}/etc" -e SMOLOFIS_DATA="${LAB}/data" \
        -e SMOLOFIS_OFFICE_FILES_IMAGE="${MEMBER_IMAGE}" -e SMOLOFIS_OFFICE_FILES_NETWORK="${NET}" \
        "${CTL_IMAGE}" python3 -I /src/office_files.py run >/dev/null
    for _ in $(seq 1 60); do
        grep -q 'serving office files' <<<"$(docker logs smolofis-office-files 2>&1)" && return 0
        sleep 1
    done
    docker logs --tail 40 smolofis-office-files >&2 || docker logs --tail 40 smolofis-office-lab-run >&2
    die "the member did not start serving"
}
start_member
pass "member serves from ${MEMBER_IP}"

docker run -d --name smolofis-office-lab-outside --network "${NET}" --ip "${OUTSIDE_IP}" \
    --entrypoint sleep "${DC_IMAGE}" 3600 >/dev/null

# smb <client> <share> <user|guest> <smbclient command>; prints NT_STATUS on failure.
smb() {
    local client=$1 share=$2 user=$3 command=$4 auth
    # Guest sessions have no session key, so they cannot sign or encrypt.
    if [[ "${user}" == guest ]]; then
        auth=(-N)
    else
        auth=(-U "${SHORT}\\${user}%${USER_PASS}" --option='client smb encrypt=required')
    fi
    docker exec -w /tmp "${client}" smbclient "//${MEMBER_IP}/${share}" "${auth[@]}" \
        -c "${command}" 2>&1
}
expect_ok() { local out; out=$(smb "$@") || die "$* failed: ${out}"; }
expect_denied() {
    local out
    if out=$(smb "$@"); then die "$* was allowed: ${out}"; fi
    grep -Eq 'NT_STATUS_(ACCESS_DENIED|LOGON_FAILURE|BAD_NETWORK_NAME|NETWORK_ACCESS_DENIED)' <<<"${out}" \
        || die "$* failed for an unexpected reason: ${out}"
}
DC=smolofis-office-lab-dc
docker exec "${DC}" sh -c 'echo "from alice" > /tmp/alice.txt; echo probe > /tmp/probe.txt'

check_access() {
    expect_ok "${DC}" Office alice 'put /tmp/alice.txt alice.txt; get alice.txt /tmp/back.txt'
    expect_ok "${DC}" Office rita 'get alice.txt /tmp/rita.txt'
    expect_denied "${DC}" Office rita 'put /tmp/probe.txt rita.txt'
    expect_denied "${DC}" Office oscar 'ls'
    expect_denied smolofis-office-lab-outside Office alice 'ls'
    expect_ok "${DC}" Public guest 'get notice.txt /tmp/notice.txt'
    expect_denied "${DC}" Public guest 'put /tmp/probe.txt guest.txt'
    expect_ok "${DC}" Public alice 'put /tmp/alice.txt alice.txt'
    expect_ok "${DC}" Public guest 'get alice.txt /tmp/guest-alice.txt'
    # Signed in, rita is herself rather than the guest, and reads Public as a directory account.
    expect_ok "${DC}" Public rita 'get alice.txt /tmp/rita-public.txt'
    expect_denied "${DC}" Public rita 'put /tmp/probe.txt rita.txt'
}
check_access
pass "Office: alice writes, rita reads only (including alice's new file), oscar is denied"
pass "Office: a client outside the share's host list is refused"
pass "Public: guests read (including alice's new file) but cannot write, rita reads only, alice writes"

if docker exec "${DC}" smbclient "//${MEMBER_IP}/Office" -U "${SHORT}\\alice%${USER_PASS}" \
        --option='client max protocol=SMB2_10' -c ls >/dev/null 2>&1; then
    die "Office accepted an SMB 2.1 client, which cannot encrypt"
fi
pass "Office refuses clients that cannot encrypt (SMB 2.1)"

log "stopping the member and starting it again from saved state"
docker stop smolofis-office-files >/dev/null
docker rm -f smolofis-office-lab-run >/dev/null 2>&1 || true
start_member
check_access
pass "member served again after a stop, without a new join"

grep -q '"trust_ok": true' <<<"$(office_files status)" || die "status did not confirm the directory trust"
pass "office_files.py status confirms the directory trust"

log "all checks passed"
[[ ${KEEP} -eq 1 ]] && log "lab kept running; remove it with: scripts/dev/office-files-lab.sh down"
