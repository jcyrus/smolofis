#!/usr/bin/env bash
# Run inside the disposable Samba fixture. Each smbclient invocation reconnects.
# Supply owner-only smbclient auth files for the subject and control accounts.
set -euo pipefail
if [[ $# != 4 || ! $1 =~ ^(read|write|none)$ ]]; then
    echo "Usage: $0 read|write|none SUBJECT_AUTH READER_AUTH WRITER_AUTH" >&2
    exit 2
fi
expected=$1
for auth in "$2" "$3" "$4"; do
    [[ -f $auth && -r $auth ]] || { echo "Missing fixture auth file" >&2; exit 2; }
done
subject=$(realpath "$2")
reader=$(realpath "$3")
writer=$(realpath "$4")
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
cd "$scratch"
token="access-$(basename "$scratch")"
printf '%s\n' "$token" > payload

client() {
    local share=$1 auth=$2 operation=$3
    local flags=(-N -U '%')
    if [[ $auth != guest ]]; then flags=(-A "$auth"); fi
    LC_ALL=C smbclient "//127.0.0.1/$share" "${flags[@]}" -c "$operation" > result 2>&1
}

deny() {
    if client "$@" || ! grep -Eq 'NT_STATUS_(ACCESS_DENIED|MEDIA_WRITE_PROTECTED)' result; then
        echo "Expected an SMB permission denial on $1" >&2
        exit 1
    fi
}

# A successful fresh download proves read access to the file contents.
check_read() {
    client "$1" "$2" "get $token fetched"
    cmp -s payload fetched
    rm fetched
}

# Docker can report a running container before smbd is listening.
for _ in {1..30}; do
    if (: >/dev/tcp/127.0.0.1/445) 2>/dev/null; then break; fi
    sleep 0.2
done
client Office "$writer" "put payload $token"
check_read Office "$reader"
deny Office "$reader" "put payload $token-reader"
case $expected in
    write)
        client Office "$subject" "put payload $token-subject"
        client Office "$subject" "del $token-subject"
        check_read Office "$subject"
        ;;
    read)
        check_read Office "$subject"
        deny Office "$subject" "put payload $token-subject"
        ;;
    none)
        deny Office "$subject" "get $token fetched"
        deny Office "$subject" "put payload $token-subject"
        ;;
esac
client Office "$writer" "del $token"
# The fixture seeds public/access-fixture.txt with this known string.
client Public guest 'get access-fixture.txt public-copy'
printf 'public fixture\n' | cmp -s - public-copy
deny Public guest "put payload $token-guest"
echo "PASS: subject $expected, control reader and writer, guest Public read only"
