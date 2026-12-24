# Custom LAN-Only Domain

By default, a SmolOfis appliance works with `smolofis.local`, its LAN IPv4
address, Coolify's `sslip.io` app URLs, and optional Tailscale access. If your
office owns a domain name, you can optionally configure a **LAN-only custom
domain** so the console, Gitea, Coolify, and Coolify-deployed apps all share
clean HTTPS subdomains while staying unreachable from the public internet.

All examples below use synthetic values (`office.example.com`,
`192.168.10.20`, `192.168.10.0/24`). Replace them with your own domain and
reserved private network details on the appliance itself — never commit real
tokens or office network details to source control.

## Subdomain layout

| Service | Example URL | Backend |
| --- | --- | --- |
| Console & staff self-service | `https://office.example.com` | `http://host.docker.internal:8091` |
| Gitea | `https://git.office.example.com` | `http://host.docker.internal:3000` (SSH stays on port `2222`) |
| Coolify UI & WebSockets | `https://coolify.office.example.com` | `:8000` (UI), `:6001` (`/app`), `:6002` (`/terminal/ws`) |
| Coolify apps & catalog apps | `https://<app>.office.example.com` | Coolify Docker labels |

Keep the Samba AD directory namespace (for example `directory.internal` in
`/etc/smolofis/directory-plan.json`) separate from your web domain so changing
your web domain never requires re-provisioning the directory.

Point the custom domain at the appliance's **primary service IP** (for example
`192.168.10.20`), not a separate dedicated Samba AD IP, so local DNS
(`smolofis-dns.service`) and Samba AD DNS can each bind port `53` on their own
address without colliding.

## 1. TLS mode

Two TLS modes are supported:

- **`acme-dns` (recommended for owned domains):** Traefik uses Let's Encrypt
  DNS-01 validation to issue a single wildcard certificate covering
  `office.example.com` and `*.office.example.com`. No inbound ports are opened,
  internal app hostnames stay out of Certificate Transparency logs, and browsers,
  phones, `git`, `curl`, Python, Node.js, and containers trust certificates
  automatically without installing a root CA. Let's Encrypt does not cover
  private IP addresses: to open the console at `https://192.168.10.20`, also
  set up the [device web CA](admin-private-access.md#device-web-ca). Both work
  side by side.
- **`web-ca` (offline / air-gapped):** Uses the appliance's own CA
  (`scripts/web_ca.py`). Devices must install the CA certificate from
  `http://office.example.com/trust`.

For Cloudflare DNS-01:

1. Create a scoped Cloudflare API token with only **Zone → DNS → Edit** on the
   single zone containing your domain.
2. Save it to `/etc/smolofis/acme-dns.env` owned by root with mode `0600`:

   ```bash
   sudo install -o root -g root -m 0600 /dev/null /etc/smolofis/acme-dns.env
   sudo tee /etc/smolofis/acme-dns.env >/dev/null <<'EOF'
   CF_DNS_API_TOKEN=replace-with-your-scoped-token
   EOF
   ```

## 2. Configure `/etc/smolofis/domain.json`

Create `/etc/smolofis/domain.json` (root-owned, mode `0644`):

```json
{
  "version": 1,
  "base_domain": "office.example.com",
  "address": "192.168.10.20",
  "services": {
    "console": "office.example.com",
    "gitea": "git.office.example.com",
    "coolify": "coolify.office.example.com"
  },
  "tls": {
    "mode": "acme-dns",
    "provider": "cloudflare"
  },
  "dns": {
    "mode": "local",
    "upstreams": ["1.1.1.1", "8.8.8.8"]
  },
  "lan_cidrs": ["192.168.10.0/24"]
}
```

Notes:

- `services.console`, `services.gitea`, and `services.coolify` must be distinct
  names equal to `base_domain` or a single-level subdomain so the wildcard
  certificate matches all of them.
- `lan_cidrs` restricts Traefik's `http` and `https` entrypoints via
  `smolofis-lan-only@file` to your office LAN (plus loopback and Docker bridge
  networks). Tailscale's CGNAT range (`100.64.0.0/10`) is rejected; remote
  administrators continue using Tailscale Serve (`https://<node>.<tailnet>.ts.net`),
  which connects directly to `127.0.0.1:8091` and bypasses Traefik.
- `gitea_cookie_secure` (optional, default `true`) controls the `Secure` flag
  on Gitea's cookies. Browsers drop those cookies over plain HTTP, so while it
  is `true`, signing in to Gitea works only at `https://git.office.example.com`
  and not at `http://192.168.10.20:3000`. Set it to `false` only until your LAN
  DNS resolves the domain: Gitea passwords and sessions then cross the LAN
  unencrypted when people use the address. Images from before this setting
  refuse the file, and refuse to boot the stack with it, so remove the line
  before rolling back to one.
- Set `dns.mode` to `"external"` if your router, Pi-hole, or AdGuard already
  serves wildcard DNS records for `office.example.com`.

## 3. Plan and apply

Run the read-only check first:

```bash
sudo smolofis-admin domain plan
```

The plan validates `domain.json`, verifies `acme-dns.env` ownership/mode, checks
for collisions with `/etc/smolofis/directory-plan.json`, checks whether
`/etc/smolofis/panel-auth.json` includes `https://<console>`, and lists any
existing Coolify `*.sslip.io` applications or services.

Apply when ready:

```bash
sudo smolofis-admin domain apply --confirm
```

Inspect status at any time:

```bash
sudo smolofis-admin domain status
```

To remove custom domain configuration and restore default `smolofis.local`
behavior (your `/etc/smolofis/acme-dns.env` file is preserved so credentials
are not silently destroyed):

```bash
sudo smolofis-admin domain clear --confirm
```

## 4. Console origins and enrollment

Add `https://office.example.com` to `origins` in `/etc/smolofis/panel-auth.json`
(keeping your existing `ts.net` origin if you use Tailscale Serve), then
re-enroll because enrollment binds the configuration file digest:

```bash
sudo smolofis-admin console-enroll <admin-username>
sudo systemctl restart smolofis-console-preview.service
```

When `/etc/smolofis/console-lan` is enabled, `--private-console` can also run
on a LAN-only appliance without a `ts.net` origin. `console-access-check` and
`smolofis-console-https-preview.service` still require a single `ts.net` origin
for Tailscale Serve.

## 5. Router split-horizon DNS

When `dns.mode` is `"local"`, `smolofis-dns.service` runs `dnsmasq` bound only
to `address:53` (never conflicting with Samba AD DNS on its separate IP). It
resolves `office.example.com` and `*.office.example.com` to `address`, forwards
your Samba AD DNS zone (if present) to the directory IP, answers `NXDOMAIN` for
Firefox's DoH canary `use-application-dns.net`, and forwards all other queries
to `dns.upstreams`.

Configure your office router in one of two ways:

- **Recommended (conditional forwarder):** Keep your router as the DHCP DNS
  server so office internet keeps working if the appliance reboots, and forward
  only `office.example.com` to `192.168.10.20:53`.
- **Fallback (DHCP DNS):** Set your router's LAN DHCP DNS server to
  `192.168.10.20`.

## 6. Migrating existing Coolify `*.sslip.io` apps

Applying a custom domain updates Coolify's server `wildcard_domain` to
`https://office.example.com` for **new** deployments, without restarting
existing apps.

For each existing `*.sslip.io` app reported by `smolofis-admin domain plan`:

1. Open the app/service in Coolify (`https://coolify.office.example.com`).
2. Change its **Domains** field from `http://<name>-<id>.192.168.10.20.sslip.io`
   to a clean single-level hostname such as `https://ollama.office.example.com`.
3. Click **Save** and **Redeploy/Restart**.

Avoid multi-level subdomains like `a.b.office.example.com`, which the wildcard
certificate `*.office.example.com` does not match.

## 7. Offline `web-ca` mode

If you set `"tls": {"mode": "web-ca"}`:

1. Run `sudo smolofis-admin domain apply --confirm`.
2. Initialize (or re-initialize if an earlier CA lacked your custom domain in its
   Name Constraints) the device web CA with `sudo smolofis-admin web-ca init`.
3. Have each office device install the CA from `http://office.example.com/trust`
   after verifying the SHA-256 fingerprint.
