#!/usr/bin/env bash
# Run only on the disposable, joined file server with a live writer session fixture.
set -euo pipefail
umask 077
domain=$1
readers=$2
writers=$3
member() { smolofis-admin shared-folders-member "$@"; }
refuse() {
    if member "$@"; then
        echo "Unexpected success for $1" >&2
        exit 1
    fi
}
install -d -m 0755 /etc/smolofis /srv/smolofis-shares
useradd --system --no-create-home --shell /usr/sbin/nologin smolofis-share-data
printf '{"version":1,"domain":"%s","server":"office-files","group_sids":["%s","%s"]}\n' \
    "$domain" "$readers" "$writers" > /etc/smolofis/shared-folders-member.json
member create reports --read "$readers" --write "$writers"
member create retained
member unshare retained
folder=/srv/smolofis-shares/reports
other=/srv/smolofis-shares/retained
smbclient //127.0.0.1/reports -A /root/target.auth -c 'put /etc/hostname probe'
refuse backup
smbcontrol smbd shutdown
for _ in {1..40}; do
    if ! smbcontrol smbd ping >/dev/null 2>&1; then break; fi
    sleep 0.2
done
sleep 1
gid=$(wbinfo --sid-to-gid "$readers")
setfacl -m "g:$gid:r" "$folder/probe"
setfacl -m "d:g:$gid:rx" "$folder"
python3 -c 'import os, sys; os.setxattr(sys.argv[1], "user.smolofis", b"fixture")' "$folder/probe"
metadata() {
    stat -c '%u %g %a %y' "$folder" "$folder/probe"
    getfacl -cn "$folder" "$folder/probe"
    python3 -c 'import os, sys; assert os.getxattr(sys.argv[1], "user.smolofis") == b"fixture"' "$folder/probe"
}
metadata > /tmp/before
stamp=$(member backup)
member backups | grep -Fx "$stamp reports retained"
saved=/var/backups/smolofis-shares/$stamp/reports
test "$(stat -c '%u:%a' "/var/backups/smolofis-shares/$stamp")" = 0:700
setfacl -k "$folder"
setfacl -b "$folder/probe"
echo changed > "$folder/probe"
touch "$other/later"
refuse restore "$stamp" retained --yes
test ! -e /srv/smolofis-shares/.member-restore
chown --reference="$other" "$other/later"
refuse restore "$stamp" reports
setfacl -b "$saved/probe"
refuse restore "$stamp" reports --yes
grep -Fx changed "$folder/probe"
setfacl -m "g:$gid:r" "$saved/probe"
member restore "$stamp" reports --yes
cmp /etc/hostname "$folder/probe"
metadata | cmp /tmp/before -
test -f "$other/later"
member restore "$stamp" retained --yes
test ! -e "$other/later"
test ! -e /srv/smolofis-shares/.member-restore
cmp /etc/hostname "$saved/probe"
smbd
for _ in {1..30}; do
    if (: >/dev/tcp/127.0.0.1/445) 2>/dev/null; then exit 0; fi
    sleep 0.2
done
exit 1
