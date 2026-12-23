#!/usr/bin/env bash
#
# office-files-ci.sh — guest-side office file service checks for
# scripts/install-test-iso.sh. Runs as root inside the installed appliance.
#
#   setup    start a stand-in directory, configure, join and enable the
#            shipped service, then check access
#   verify   after a reboot or signed update: the service started on its own,
#            kept the same machine account, and access is unchanged
#
# The install test keeps smolofis-directory.service disabled across the
# update, so a disposable directory container stands in for it. It takes the
# appliance's own directory plan (domain, hostname, address) and bootstrap
# administrator secret, so the shipped unit and office_files.py run with their
# default paths. The plan's address is free once the People stage has ended.
#
# Needs the image smolofis-office-lab-dc:ci (scripts/shares/OfficeLabDirectory.Dockerfile).

set -euo pipefail

readonly NET=smolofis-office-ci SUBNET=192.168.254.0/24
readonly DC=smolofis-office-ci-dc OUTSIDE=smolofis-office-ci-outside
readonly DC_IP=192.168.254.10 OUTSIDE_IP=192.168.254.30
readonly DC_IMAGE=smolofis-office-lab-dc:ci
readonly PLAN=/etc/smolofis/directory-plan.json
readonly SECRET=/var/lib/smolofis/directory/bootstrap-admin.secret
readonly SHARES=/var/lib/smolofis/office-ci
readonly RECORD=/var/lib/smolofis/office-ci-machine-guid
readonly SHORT=SMOLOFIS MEMBER=SMOLOFIS-FILES
readonly USER_PASS='Ci-User-Passw0rd!'

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "PASS: $*"; }

member_address() {
    ip -4 route get 1.1.1.1 | awk '{for (i = 1; i < NF; i++) if ($i == "src") print $(i + 1)}'
}

wait_serving() {
    local seconds=$1 _
    for _ in $(seq 1 "${seconds}"); do
        if systemctl is-active --quiet smolofis-office-files.service \
            && grep -q 'serving office files' <<<"$(docker logs smolofis-office-files 2>&1)"; then
            return 0
        fi
        sleep 1
    done
    systemctl status --no-pager smolofis-office-files.service >&2 || true
    journalctl --boot --no-pager -u smolofis-office-files.service -n 40 >&2 || true
    docker logs --tail 40 smolofis-office-files >&2 || true
    fail "the office file service is not serving"
}

machine_guid() {
    docker exec "${DC}" samba-tool computer show "${MEMBER}" --attributes=objectGUID \
        | awk '/^objectGUID:/ { print $2 }'
}

# smb <client> <share> <user|guest> <command>
smb() {
    local client=$1 share=$2 user=$3 command=$4 auth
    # Guest sessions have no session key, so they cannot sign or encrypt.
    if [[ "${user}" == guest ]]; then
        auth=(-N)
    else
        auth=(-U "${SHORT}\\${user}%${USER_PASS}" --option='client smb encrypt=required')
    fi
    docker exec -w /tmp "${client}" smbclient "//$(member_address)/${share}" "${auth[@]}" \
        -c "${command}" 2>&1
}
expect_ok() { local out; out=$(smb "$@") || fail "$* failed: ${out}"; }
expect_denied() {
    local out
    if out=$(smb "$@"); then fail "$* was allowed: ${out}"; fi
    grep -Eq 'NT_STATUS_(ACCESS_DENIED|LOGON_FAILURE|BAD_NETWORK_NAME|NETWORK_ACCESS_DENIED)' <<<"${out}" \
        || fail "$* failed for an unexpected reason: ${out}"
}

check_access() {
    docker exec "${DC}" sh -c 'echo "from alice" > /tmp/alice.txt; echo probe > /tmp/probe.txt'
    expect_ok "${DC}" Office alice 'put /tmp/alice.txt alice.txt; get alice.txt /tmp/back.txt'
    expect_ok "${DC}" Office rita 'get alice.txt /tmp/rita.txt'
    expect_denied "${DC}" Office rita 'put /tmp/probe.txt rita.txt'
    expect_denied "${DC}" Office oscar 'ls'
    expect_denied "${OUTSIDE}" Office alice 'ls'
    expect_ok "${DC}" Public guest 'get notice.txt /tmp/notice.txt'
    expect_denied "${DC}" Public guest 'put /tmp/probe.txt guest.txt'
    expect_ok "${DC}" Public alice 'put /tmp/alice.txt alice.txt'
    expect_ok "${DC}" Public guest 'get alice.txt /tmp/guest-alice.txt'
    # Signed in, rita is herself rather than the guest, and reads Public as a directory account.
    expect_ok "${DC}" Public rita 'get alice.txt /tmp/rita-public.txt'
    expect_denied "${DC}" Public rita 'put /tmp/probe.txt rita.txt'
    if docker exec "${DC}" smbclient "//$(member_address)/Office" -U "${SHORT}\\alice%${USER_PASS}" \
            --option='client max protocol=SMB2_10' -c ls >/dev/null 2>&1; then
        fail "Office accepted an SMB 2.1 client, which cannot encrypt"
    fi
    pass "Office: editors write, viewers read only, outsiders and other hosts are refused, encryption is required"
    pass "Public: guests read (including an editor's new file) but cannot write, signed-in viewers read only, editors write"
}

check_status() {
    python3 -c '
import json, sys
report = json.load(sys.stdin)
for key in ("configured", "config_valid", "image_present", "joined", "running", "trust_ok"):
    assert report.get(key) is True, (key, report)
' <<<"$(smolofis-admin office-files status)" || fail "office-files status is not healthy"
    pass "office-files status: configured, image present, joined, running and trusted"
}

setup() {
    python3 -c '
import json, sys
plan = json.load(open(sys.argv[1]))
assert (plan["address"], plan["hostname"], plan["short_domain"]) == ("192.168.254.10", "smolofis-dc", "SMOLOFIS"), plan
' "${PLAN}" || fail "the directory plan is not the install test fixture"
    if systemctl is-active --quiet smolofis-directory.service; then
        fail "the appliance directory is running; the stand-in needs its address"
    fi
    [[ -s "${SECRET}" ]] || fail "the bootstrap administrator secret is missing"
    smolofis-admin office-files status >/dev/null
    [[ ! -e /etc/smolofis/office-files.json ]] || fail "office-files.json already exists"

    docker network create --subnet "${SUBNET}" "${NET}" >/dev/null
    # Provisioning writes security.NTACL extended attributes, which need CAP_SYS_ADMIN.
    docker run -d --restart unless-stopped --name "${DC}" --hostname smolofis-dc \
        --cap-add SYS_ADMIN --network "${NET}" --ip "${DC_IP}" \
        -e LAB_REALM=OFFICE.SMOLOFIS.TEST -e LAB_DOMAIN="${SHORT}" -e LAB_HOST_IP="${DC_IP}" \
        -v "${SECRET}:/run/admin.secret:ro" -v smolofis-office-ci-dc:/var/lib/samba \
        "${DC_IMAGE}" >/dev/null
    local _
    for _ in $(seq 1 120); do
        docker exec "${DC}" samba-tool user list >/dev/null 2>&1 && break
        sleep 2
    done
    docker exec "${DC}" samba-tool user list >/dev/null 2>&1 \
        || { docker logs --tail 40 "${DC}" >&2; fail "the stand-in directory did not start"; }
    for group in "Office Editors" "Office Viewers" "Public Editors"; do
        docker exec "${DC}" samba-tool group add "${group}" >/dev/null
    done
    for user in alice rita oscar; do
        docker exec "${DC}" samba-tool user create "${user}" "${USER_PASS}" >/dev/null
    done
    docker exec "${DC}" samba-tool group addmembers "Office Editors" alice >/dev/null
    docker exec "${DC}" samba-tool group addmembers "Public Editors" alice >/dev/null
    docker exec "${DC}" samba-tool group addmembers "Office Viewers" rita >/dev/null
    docker run -d --restart unless-stopped --name "${OUTSIDE}" --network "${NET}" --ip "${OUTSIDE_IP}" \
        --entrypoint sleep "${DC_IMAGE}" infinity >/dev/null
    pass "stand-in directory has alice (editor), rita (viewer) and oscar (no access)"

    install -d -m 0755 "${SHARES}/office" "${SHARES}/public"
    echo 'public notice' > "${SHARES}/public/notice.txt"
    umask 077
    cat > /etc/smolofis/office-files.json <<EOF
{"version":1,"address":"$(member_address)","netbios_name":"${MEMBER}",
 "allowed_networks":["${SUBNET}"],
 "shares":[
  {"name":"Office","path":"${SHARES}/office","read_group":"Office Viewers",
   "write_group":"Office Editors","encrypt":true,"hosts":["${DC_IP}"]},
  {"name":"Public","path":"${SHARES}/public","read_group":null,
   "write_group":"Public Editors","guest_read":true,"encrypt":false}]}
EOF
    smolofis-admin office-files join >/dev/null
    pass "smolofis-admin office-files join joined the shipped image to the directory"
    machine_guid > "${RECORD}"
    [[ -s "${RECORD}" ]] || fail "the member's machine account is missing"

    # The image enables the unit; the config and the join are the opt-in.
    systemctl is-enabled --quiet smolofis-office-files.service || fail "the image does not enable the service"
    systemctl start smolofis-office-files.service
    wait_serving 120
    pass "the shipped unit serves from $(member_address)"
    check_status
    check_access
}

verify() {
    systemctl is-enabled --quiet smolofis-office-files.service || fail "the updated image does not enable the service"
    # The stand-in directory starts with Docker; the service retries until it answers.
    wait_serving 300
    pass "the service started on its own after boot"
    [[ "$(machine_guid)" == "$(cat "${RECORD}")" ]] || fail "the member's machine account changed"
    pass "the member kept its machine account without a new join"
    check_status
    check_access
}

case "${1:-}" in
    setup) setup ;;
    verify) verify ;;
    *) echo "usage: office-files-ci.sh setup|verify" >&2; exit 2 ;;
esac
