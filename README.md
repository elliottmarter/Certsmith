# Certsmith

Certsmith requests and automatically renews TLS certificates from Let's Encrypt (or any ACME CA) on Windows servers, then installs them where they are needed: IIS sites, Remote Desktop Services, the Windows certificate store, folders, or your own PowerShell scripts.

It is a single `certsmith.exe` that runs as a Windows service with a small web UI at `http://127.0.0.1:8471`.

- **Many clients, many DNS providers.** Each certificate can use its own DNS credentials. 190+ DNS providers are supported (Cloudflare, Azure DNS, Route 53, GoDaddy, OVH, DigitalOcean, Hetzner and so on) through the [lego](https://github.com/go-acme/lego) library.
- **DNS-01 and HTTP-01.** DNS-01 works for internal servers that are not reachable from the internet and for wildcards. HTTP-01 can write into an IIS site's folder (webroot) or listen on port 80 itself.
- **Automatic renewal.** By default a certificate is renewed when one third of its lifetime is left, or earlier if the CA asks through ACME Renewal Information (ARI). This keeps working as certificate lifetimes get shorter. You can also set a fixed number of days. Failures are retried with back-off (1h, 2h, 4h … up to 24h).
- **Deploy steps** run in order after every renewal:
  - *Windows certificate store*: import into `LocalMachine\My` (or another store).
  - *IIS*: bind to a site (creating the HTTPS binding if needed, with SNI when a host name is set) and/or move every binding that used the previous certificate.
  - *Remote Desktop Services*: RDP listener, standalone RD Gateway, and/or RDS deployment roles (`RDGateway`, `RDWebAccess`, `RDRedirector`, `RDPublishing`) through `Set-RDCertificate`.
  - *Export*: PEM and/or PFX files to a local folder or share.
  - *PowerShell script*: a `.ps1` file or inline script, with the certificate details in `CERTSMITH_*` environment variables.
- **Secrets are encrypted** with Windows DPAPI (machine scope): ACME account keys, DNS credentials and PFX passwords. The data folder is locked down to SYSTEM and Administrators.

## Install

1. Download `certsmith.exe` from the [latest release](../../releases/latest). Every change pushed to `main` is built, tested and published as a new release automatically.
2. **Double-click it** and accept the Windows admin prompt. Certsmith copies itself to `C:\Program Files\Certsmith\`, installs and starts the `Certsmith` service (automatic start, restarts on failure) and opens `http://127.0.0.1:8471` in your browser.

Double-clicking a newer `certsmith.exe` later updates the installed copy and restarts the service. Double-clicking when it is already installed just opens the web UI.

From an elevated PowerShell you can also use:
- `certsmith.exe install` to install the service from the exe's current folder,
- `certsmith.exe uninstall` to remove the service (your data is kept),
- `certsmith.exe run` to run in the foreground without a service (deploy steps for IIS, RDS and the certificate store need an elevated console).

Data lives in `C:\ProgramData\Certsmith`:
- `certsmith.json`: configuration and state (secrets inside are DPAPI-encrypted)
- `certs\<id>\`: the current certificate as `cert.pem`, `chain.pem`, `fullchain.pem`, `privkey.pem` and `certificate.pfx`
- `logs\certsmith.log`: the service log

## First certificate

1. **ACME accounts → Add account.** Pick *Let's Encrypt staging* first to test your setup (staging certificates are not trusted by browsers), then add *Let's Encrypt* for real certificates.
2. **DNS credentials → Add credentials.** Give it a name such as "Contoso – Cloudflare", pick the provider and fill in its API credentials. For Cloudflare, create an API token with *Zone → Zone → Read* and *Zone → DNS → Edit* and put it in `CF_DNS_API_TOKEN`.
3. **Certificates → Add certificate.** Enter the domains, choose the client, the account and the DNS credentials, then add deploy steps. For example:
   - an RDS server: *Use for Remote Desktop Services* with "RDP listener" ticked, plus the deployment roles if it is an RD Gateway / RD Web server;
   - an IIS server: *Bind to an IIS site* with the site name and host name.
4. Save. Certsmith requests the certificate straight away and shows the result and the deploy output on the certificate's page.

Deploy steps run on the machine where Certsmith runs. To deploy to another server, run Certsmith on that server too, or use a PowerShell script step with `Invoke-Command`/`Copy-Item` to push the PFX to it.

## Settings

- **Listen address**: defaults to `127.0.0.1:8471` (local only). To reach the UI from another machine set it to `0.0.0.0:8471`. An admin password is then required (browser login, any user name). Restart the service after changing it. Put it behind HTTPS (for example an IIS reverse proxy using a Certsmith certificate) if it is reachable from a network you don't trust.
- **DNS resolvers**: set public resolvers such as `1.1.1.1:53` if the server's own DNS answers with an internal (split-horizon) zone, so propagation checks see the public records.
- **Check interval**: how often Certsmith looks for certificates to renew (default 60 minutes).

## Script step variables

| Variable | Value |
| --- | --- |
| `CERTSMITH_THUMBPRINT` / `CERTSMITH_PREV_THUMBPRINT` | SHA-1 thumbprint of the new / previous certificate |
| `CERTSMITH_PFX_PATH`, `CERTSMITH_PFX_PASSWORD` | PFX file and its password |
| `CERTSMITH_CERT_PEM`, `CERTSMITH_CHAIN_PEM`, `CERTSMITH_FULLCHAIN_PEM`, `CERTSMITH_KEY_PEM` | PEM file paths |
| `CERTSMITH_DOMAINS`, `CERTSMITH_PRIMARY_DOMAIN` | Comma-separated domains, first domain |
| `CERTSMITH_NOT_AFTER` | Expiry (RFC 3339) |

Example: restart a service after renewal
```powershell
Restart-Service MyApp
```

## Development

```bash
go test ./...
GOOS=windows go build -o certsmith.exe .
test/e2e/run.sh        # full issuance test against Pebble, the Let's Encrypt test CA
```

The DNS provider list in `internal/providers/catalog.json` is generated from lego's provider metadata: after upgrading lego run `go generate ./internal/providers`.
