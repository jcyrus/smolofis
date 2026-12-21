# Disposable Samba AD directory for the office file service lab and install
# test. Never shipped in the appliance. Also provides smbclient for checks.
FROM debian:trixie-slim
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        samba samba-ad-dc samba-ad-provision krb5-user winbind smbclient \
    && rm -rf /var/lib/apt/lists/* \
    && rm -f /etc/samba/smb.conf
COPY office-lab-directory.sh /usr/local/sbin/office-lab-directory
RUN chmod 0755 /usr/local/sbin/office-lab-directory
CMD ["/usr/local/sbin/office-lab-directory"]
