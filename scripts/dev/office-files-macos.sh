#!/usr/bin/env bash
#
# office-files-macos.sh — check the office file service with the native macOS
# SMB client against a kept lab (scripts/dev/office-files-lab.sh keep).
#
# OrbStack does not route the lab subnet to macOS, so two socat forwarders
# carry the connection: 127.0.0.1:1445 on the Mac, then a hop inside the lab
# directory container's network namespace. The member therefore sees the
# client at the directory's address, which the Office share's host list
# allows. Only transport is forwarded; sign-in, encryption and file
# operations are the macOS client's own.
#
# Checks: an editor creates, reads and deletes on Office over an encrypted
# SMB 3 session; a viewer reads but cannot create or delete; a user outside
# both groups is refused (confirmed by NT_STATUS_ACCESS_DENIED in the
# member's log); a guest reads Public but cannot write; an editor writes Public.

set -uo pipefail

readonly HOP=office-mac-hop FWD=office-mac-fwd PORT=1445
readonly NET=smolofis-office-lab DC=smolofis-office-lab-dc MEMBER=smolofis-office-files
readonly MEMBER_IP=172.30.77.20 DC_IP=172.30.77.10
# The lab's synthetic password, percent-encoded for an smb:// URL.
readonly PASS='Lab-User-Passw0rd%21'
readonly HOST="127.0.0.1:${PORT}"

[[ "$(uname -s)" == Darwin ]] || { echo "office-files-macos: run this on macOS" >&2; exit 2; }
docker inspect "${MEMBER}" >/dev/null 2>&1 \
    || { echo "office-files-macos: start the lab with scripts/dev/office-files-lab.sh keep" >&2; exit 2; }

MNT="$(mktemp -d "${TMPDIR:-/tmp}/office-files-macos.XXXXXX")"
passed=0 failed=0

unmount() { umount "${MNT}" 2>/dev/null || diskutil unmount force "${MNT}" >/dev/null 2>&1 || true; }
cleanup() {
    unmount
    rmdir "${MNT}" 2>/dev/null || true
    docker rm -f "${FWD}" "${HOP}" >/dev/null 2>&1 || true
}
trap cleanup EXIT

result() {
    if [[ "$1" == 0 ]]; then echo "PASS: $2"; passed=$((passed + 1))
    else echo "FAIL: $2"; failed=$((failed + 1)); fi
}
mount_as() { mount_smbfs -N "//$1@${HOST}/$2" "${MNT}" 2>&1; }
denied() { ! "$@" 2>/dev/null; }
# reads <file> <expected contents>
reads() { [[ "$(cat "$1" 2>/dev/null)" == "$2" ]]; }

docker rm -f "${FWD}" "${HOP}" >/dev/null 2>&1 || true
docker run -d --rm --name "${HOP}" --network "container:${DC}" alpine/socat \
    "TCP-LISTEN:${PORT},fork,reuseaddr" "TCP:${MEMBER_IP}:445" >/dev/null
docker run -d --rm --name "${FWD}" --network "${NET}" -p "127.0.0.1:${PORT}:${PORT}" alpine/socat \
    "TCP-LISTEN:${PORT},fork,reuseaddr" "TCP:${DC_IP}:${PORT}" >/dev/null
for _ in $(seq 1 20); do nc -z -G 1 127.0.0.1 "${PORT}" 2>/dev/null && break; sleep 1; done

mount_as "SMOLOFIS;alice:${PASS}" Office >/dev/null; result $? "alice (editor) mounts Office"
echo "from macOS" > "${MNT}/mac-alice.txt"; result $? "alice creates a file"
reads "${MNT}/mac-alice.txt" "from macOS"; result $? "alice reads it back"
cp "${MNT}/mac-alice.txt" "${MNT}/mac-keep.txt"; result $? "alice leaves a file for the viewer"
rm "${MNT}/mac-alice.txt"; result $? "alice deletes a file"
session="$(smbutil statshares -m "${MNT}" 2>/dev/null)"
grep -Eq 'SMB_VERSION +SMB_3' <<<"${session}" && grep -Eq 'ENCRYPTION_REQUIRED +TRUE' <<<"${session}"
result $? "the Office session is SMB 3 with encryption required ($(awk '/SMB_CURR_ENCRYPT_ALGORITHM/ {print $2}' <<<"${session}"))"
unmount

mount_as "SMOLOFIS;rita:${PASS}" Office >/dev/null; result $? "rita (viewer) mounts Office"
reads "${MNT}/mac-keep.txt" "from macOS"; result $? "rita reads alice's file"
denied sh -c "echo x > '${MNT}/mac-rita.txt'"; result $? "rita cannot create files"
denied rm "${MNT}/mac-keep.txt"; result $? "rita cannot delete alice's file"
unmount

since="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
if mount_as "SMOLOFIS;oscar:${PASS}" Office >/dev/null; then
    result 1 "oscar (no group) is refused"; unmount
else
    # macOS retries a refused tree connect and reports a timeout, so confirm
    # the reason on the server.
    grep -q "user 'SMOLOFIS\\\\oscar' (from session setup) not permitted to access this share (Office)" \
        <<<"$(docker logs --since "${since}" "${MEMBER}" 2>&1)"
    result $? "oscar (no group) is refused: signed in, then NT_STATUS_ACCESS_DENIED on the share"
fi

mount_as "guest:" Public >/dev/null; result $? "a guest mounts Public"
reads "${MNT}/notice.txt" "public notice"; result $? "the guest reads the notice"
denied sh -c "echo x > '${MNT}/mac-guest.txt'"; result $? "the guest cannot write Public"
unmount
mount_as "SMOLOFIS;alice:${PASS}" Public >/dev/null; result $? "alice mounts Public"
echo hi > "${MNT}/mac-alice-public.txt" && rm "${MNT}/mac-alice-public.txt"; result $? "alice writes and deletes on Public"
unmount

mount_as "SMOLOFIS;alice:${PASS}" Office >/dev/null && rm -f "${MNT}/mac-keep.txt"
unmount

echo "macOS $(sw_vers -productVersion): ${passed} passed, ${failed} failed"
[[ "${failed}" == 0 ]]
