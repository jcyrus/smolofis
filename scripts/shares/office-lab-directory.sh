#!/usr/bin/env bash
#
# office-lab-directory — provision (once) and run a disposable Samba AD
# directory for office file service tests. Never shipped in the appliance.
#
# Environment: LAB_REALM, LAB_DOMAIN, LAB_HOST_IP.
# The administrator password is read from /run/admin.secret.
# Directory state lives in /var/lib/samba; mount a volume there to keep it.

set -euo pipefail

: "${LAB_REALM:?}" "${LAB_DOMAIN:?}" "${LAB_HOST_IP:?}"
readonly SAVED=/var/lib/samba/lab-smb.conf

if [[ ! -s /var/lib/samba/private/sam.ldb ]]; then
    samba-tool domain provision --realm="${LAB_REALM}" --domain="${LAB_DOMAIN}" --server-role=dc \
        --dns-backend=SAMBA_INTERNAL --host-ip="${LAB_HOST_IP}" \
        --adminpass="$(cat /run/admin.secret)" --option='dns forwarder = 127.0.0.1' >/dev/null
    cp /etc/samba/smb.conf "${SAVED}"
fi
# A re-created container starts without the generated configuration.
[[ -s /etc/samba/smb.conf ]] || cp "${SAVED}" /etc/samba/smb.conf
cp /var/lib/samba/private/krb5.conf /etc/krb5.conf
exec samba --foreground --no-process-group
