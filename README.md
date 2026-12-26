# RST Bastion

[中文](README.zh-CN.md) · [Editions](EDITIONS.md) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md)

RST Bastion is a self-hosted web bastion host. Your team reaches servers, desktops
and databases through the browser or their own clients, without ever seeing the
real passwords, and every session is recorded.

## What it does

- **Access**: SSH, RDP, VNC, Telnet and Kubernetes in the browser; MySQL,
  PostgreSQL and Redis with a web client. Native SSH, SFTP and database clients
  connect with short-lived tokens.
- **Control**: grant access by user, group, asset and account; allow or deny
  uploads, downloads and clipboard; block or alert on commands and SQL; restrict
  sign-in by address and time.
- **Audit**: session recordings, live monitoring and forced disconnect, command,
  SQL, file transfer, sign-in and operation logs. Recordings can go to S3-compatible
  storage.
- **Sign-in security**: TOTP, passkeys, SMS and RADIUS second factors, enforced
  MFA, password policy, LDAP / Active Directory.
- **Operations**: scheduled jobs, batch commands, access gateways for isolated
  networks, encrypted backup and restore, signed upgrades with automatic rollback.

The Community Edition in this repository has no user or asset limit and needs no
registration. The Professional and Enterprise Editions add single sign-on,
approvals, command review, password rotation and multiple organizations; see
[EDITIONS.md](EDITIONS.md).

The console is available in Chinese and English.

## Install

You need a Linux host (amd64 or arm64) with Docker, the compose plugin and
systemd. Build an installation package from source (Go 1.26, Docker 28 or later
with buildx, and bash):

```bash
git clone https://github.com/Reallysec/RST-Bastion.git && cd RST-Bastion
deploy/package.sh 1.4.0 amd64      # writes dist/bastion-1.4.0-linux-amd64.tar.gz
```

Then on the target host:

```bash
tar xzf bastion-1.4.0-linux-amd64.tar.gz
sudo mv bastion-1.4.0-linux-amd64 /opt/bastion
cd /opt/bastion && sudo ./install.sh
sudo cat data/initial-admin-password
```

Open `https://<host>:8088` and sign in as `admin`. The certificate is self-signed
until you replace it. The full guide, covering HTTPS, reverse proxies, backup and
upgrades, is in [docs/DEPLOY.md](docs/DEPLOY.md) (Chinese).

## Network access

The Community Edition makes no outbound connections of its own: no telemetry, no
license checks, and update checks are off until you set `UPDATE_URL`. It connects
only to the assets and services you configure.

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Copyright (c) 2026-present Anhui Reallysec Information Technology Ltd.

The code in this repository is licensed under [AGPL-3.0-only](LICENSE), except
third-party components under their own licenses
([THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md)). If you modify it and let others
use it over a network, you must offer them your source code; the link in the user
menu does this, and `SourceURL` in `server/branding/branding.go` sets where it
points. A [commercial license](LICENSE-COMMERCIAL.md) is available for the paid
editions.

RST Bastion is derived from [Next Terminal](https://github.com/next-terminal/next-terminal)
1.x by dushixiang, as published under the Apache License 2.0, and has been
substantially modified. It is not affiliated with or endorsed by that project. See
[NOTICE](NOTICE).
