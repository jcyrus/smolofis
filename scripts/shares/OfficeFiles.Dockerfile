# Office file service: a Samba domain member joined to the appliance directory.
# Built during the ISO build and shipped in the pre-cached image bundle. The
# appliance runs it through smolofis-office-files.service; see
# scripts/shares/office_files.py for configuration, join and start-up.
FROM debian:trixie-slim
RUN apt-get update \
    && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        samba winbind libnss-winbind libpam-winbind krb5-user acl \
    && rm -rf /var/lib/apt/lists/* \
    && sed -i '/^passwd:/s/$/ winbind/; /^group:/s/$/ winbind/' /etc/nsswitch.conf \
    && rm -f /etc/samba/smb.conf
COPY office-files-entrypoint.sh /usr/local/sbin/office-files-entrypoint
RUN chmod 0755 /usr/local/sbin/office-files-entrypoint
ENTRYPOINT ["/usr/local/sbin/office-files-entrypoint"]
CMD ["serve"]
