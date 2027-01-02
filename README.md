<p align="center">
  <img src=".github/assets/logo.png" width="96" height="96" alt="RST Bastion">
</p>

<h1 align="center">RST Bastion</h1>

<p align="center">
  <b>Give your team access to servers, not the passwords.</b><br>
  A self-hosted bastion host for SSH, RDP, VNC, Telnet, Kubernetes and databases:<br>
  connect from the browser or your own client, control every command, record every session. Open source, no user or asset limit.
</p>

<p align="center">
  <a href="https://github.com/Reallysec/RST-Bastion/releases"><img src="https://img.shields.io/github/v/release/Reallysec/RST-Bastion?label=release&color=475569" alt="Latest release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0-1BA9F5" alt="License: AGPL-3.0"></a>
  <img src="https://img.shields.io/badge/arch-amd64_%7C_arm64-334155" alt="amd64 and arm64">
  <img src="https://img.shields.io/badge/deploy-Docker-2496ED?logo=docker&logoColor=white" alt="Deploy with Docker">
  <a href="https://reallysec.com/en/docs/rst-bastion"><img src="https://img.shields.io/badge/docs-reallysec.com-343741" alt="Documentation"></a>
</p>

<p align="center">
  <b>English</b> · <a href="README.zh-CN.md">简体中文</a> · <a href="https://reallysec.com/en/docs/rst-bastion">Docs</a> · <a href="EDITIONS.md">Editions</a> · <a href="https://github.com/Reallysec/RST-Bastion/releases">Releases</a> · <a href="https://github.com/Reallysec/RST-Bastion/issues">Report an issue</a>
</p>

<p align="center">
  <img src=".github/assets/command-logs.en.png" alt="Command logs: who ran what on which server, with a blocked command and an alert" width="92%">
</p>

## Why RST Bastion

- **Nobody needs the real password.** Asset credentials are stored encrypted on the bastion, which signs in on the user's behalf. Native clients get a short-lived token instead.
- **Control during the session, not only at the door.** Block or alert on dangerous commands and SQL, allow or deny uploads, downloads and clipboard, watch a live session and cut it off.
- **Every session leaves a record.** Recordings, commands, SQL statements, file transfers, sign-ins and admin operations, kept in one place.
- **Your data stays in your network.** The Community Edition makes no outbound connections of its own: no telemetry, no registration, no license checks.

## Quick start

You need a Linux host (amd64 or arm64) with Docker, the compose plugin and systemd ([full requirements](https://reallysec.com/en/docs/rst-bastion/install/requirements)).

The Community Edition is built from this source. On a build machine with Go 1.26, Docker 28 or later with buildx, and bash:

```bash
git clone https://github.com/Reallysec/RST-Bastion.git && cd RST-Bastion
deploy/package.sh 1.5.2 amd64      # or arm64; writes dist/bastion-1.5.2-linux-amd64.tar.gz
```

Copy the package to the target host and install it:

```bash
tar xzf bastion-1.5.2-linux-amd64.tar.gz
sudo mv bastion-1.5.2-linux-amd64 /opt/bastion
cd /opt/bastion && sudo ./install.sh
sudo cat data/initial-admin-password
```

`install.sh` loads the images, writes `.env`, creates a self-signed certificate and starts the containers. The package contains the images, so the target host needs no internet access.

Open `https://<host>:8088`, sign in as `admin` with that password, and change it when asked. The browser warns about the certificate until you replace it with your own.

HTTPS, reverse proxies, backup, upgrades and every `.env` key: [installation docs](https://reallysec.com/en/docs/rst-bastion/install/deploy) and [docs/DEPLOY.md](docs/DEPLOY.md) (Chinese).

## Features

Everything below is open source, with no limit on users or assets.

- **Web access**: SSH, RDP, VNC, Telnet and Kubernetes in the browser, with file upload, download and online editing.
- **Databases**: a web client for MySQL, PostgreSQL and Redis, and a proxy for `mysql`, `psql`, `redis-cli`, DBeaver and other native clients.
- **Native SSH and SFTP**: use your own terminal or SFTP client with a short-lived token or a public key.
- **Access gateways**: reach isolated networks through an SSH tunnel or an RD Gateway.
- **Authorization**: users, groups and custom roles; grants by user, group, asset and account; separate control of upload, download, copy and paste.
- **Command and SQL filtering**: block or alert by command or regular expression.
- **Sign-in security**: password policy, LDAP / Active Directory, RADIUS, authenticator apps, passkeys and SMS; MFA enforced by role or group; limits by source address and time.
- **Session audit**: recording and replay, live monitoring and forced disconnect.
- **Logs**: commands, SQL, file transfers, sign-ins and operations; forwarding to a syslog server.
- **Retention**: recordings in S3-compatible object storage; manual deletion of audit records can be blocked.
- **Operations**: scheduled jobs, batch commands, notifications in the console, by email and by webhook.
- **Backup**: encrypted export and restore.
- **Languages**: the console is available in English and Chinese.

<table>
  <tr>
    <td><img src=".github/assets/live-sessions.en.png" alt="Live sessions: monitor or disconnect"></td>
    <td><img src=".github/assets/terminal.en.png" alt="SSH terminal in the browser"></td>
  </tr>
</table>

<table>
  <tr>
    <td><img src=".github/assets/database.en.png" alt="Web client for MySQL"></td>
    <td><img src=".github/assets/desktop.en.png" alt="Remote desktop in the browser"></td>
  </tr>
</table>

## Paid editions

For teams that need approvals and company sign-in, or that serve several organizations:

| | Community | Professional | Enterprise |
|---|:---:|:---:|:---:|
| Everything under [Features](#features) | ✅ | ✅ | ✅ |
| **Single sign-on**: OIDC, WeCom, DingTalk, Feishu | — | ✅ | ✅ |
| **Approvals**: sign-in, asset access tickets, command and SQL review | — | ✅ | ✅ |
| **Account automation**: password rotation, account push and discovery | — | ✅ | ✅ |
| **Session sharing**, **file distribution and playbooks**, **compliance reports** | — | ✅ | ✅ |
| **Multiple organizations** with isolated assets, grants and audit data | — | — | ✅ |
| **One-click upgrade** in the console with automatic rollback | — | ✅ | ✅ |
| License | AGPL-3.0 | Commercial | Commercial |

The paid editions are a separate build with a ready-made installation package. They use the same database schema, so you can move from Community and keep your data. [Start a 14-day trial](https://reallysec.com/en/trial?product=rst-bastion) · [Compare the editions](EDITIONS.md)

**Our commitment:** we will not move a feature that is already open source into a paid edition, and we will not limit users or assets in the Community Edition. [Full text](EDITIONS.md#our-commitments)

## Architecture and data boundary

<p align="center">
  <img src=".github/assets/arch.en.svg" alt="Architecture: clients reach the bastion, which connects to your assets with stored credentials" width="72%">
</p>

- **Inbound**: 8088 for the console, 8089 for native SSH and SFTP clients, and the database proxy ports if you turn them on.
- **Outbound**: only the assets and services you configure. Update checks are off until you set `UPDATE_URL`.
- **Storage**: everything is in `data/` on your host. Asset passwords are encrypted with the key in `data/.encryption-key`; back it up together with the database, because encrypted data cannot be recovered without it.

## Supported environments

| Component | Supported |
|---|---|
| Host | Linux on amd64 or arm64, with Docker, the compose plugin and systemd |
| Asset protocols | SSH, RDP, VNC, Telnet, Kubernetes, MySQL, PostgreSQL, Redis |
| Directory and sign-in | Local accounts, LDAP / Active Directory, RADIUS |
| Recording storage | Local disk or S3-compatible object storage |

## Support

- **New versions and security fixes**: choose Watch › Custom on this repository and tick Releases and Security alerts.
- **Questions and bugs**: open an [issue](https://github.com/Reallysec/RST-Bastion/issues).
- **Security vulnerabilities**: do not open a public issue; follow the [security policy](SECURITY.md).
- **Contributing**: see the [contributing guide](CONTRIBUTING.md).

## License

The code in this repository is licensed under the [GNU AGPL-3.0](LICENSE) (AGPL-3.0-only), except third-party components under their own licenses: [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md). If you modify it and let others use it over a network, you must offer them your source code. The link in the user menu does this; `SourceURL` in `server/branding/branding.go` sets where it points. The paid editions are covered by the [commercial license](LICENSE-COMMERCIAL.md). "RST", "Reallysec", "斯普朗克" and the product logos are [trademarks](TRADEMARKS.md).

RST Bastion is derived from [Next Terminal](https://github.com/next-terminal/next-terminal) 1.x by dushixiang, as published under the Apache License 2.0, and has been substantially modified. It is not affiliated with or endorsed by that project. See [NOTICE](NOTICE).

Copyright (c) 2026-present Anhui Reallysec Information Technology Ltd.
