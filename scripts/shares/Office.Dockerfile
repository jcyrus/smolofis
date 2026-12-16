# Disposable install-test client and server. Never shipped in the appliance.
FROM debian:trixie-slim
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        samba smbclient winbind libnss-winbind acl python3 openssh-server sudo restic \
    && rm -f /etc/ssh/ssh_host_* \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd designers && useradd -M subject && useradd -M reader && useradd -M writer \
    && useradd -M -G designers inherited
COPY check-standalone-access.sh /check-access
COPY check-member-backup.sh /check-member-backup
