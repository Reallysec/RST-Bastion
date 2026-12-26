# RST Bastion Editions

[中文](EDITIONS.zh-CN.md)

RST Bastion is open core. The **Community Edition** is the open-source core. The
**Professional Edition** adds what an IT department needs for approvals and
company sign-in, and the **Enterprise Edition** adds multiple organizations. A
14-day trial unlocks the paid features.

| | Community | Professional | Enterprise |
|---|:--:|:--:|:--:|
| License | [AGPL-3.0](LICENSE) | [Commercial](LICENSE-COMMERCIAL.md) | [Commercial](LICENSE-COMMERCIAL.md) |
| Users | Unlimited | Unlimited | Unlimited |
| Assets | Unlimited | By license; going over only shows a reminder | Unlimited |

● included · ○ not included

| Access | Community | Professional | Enterprise |
|---|:--:|:--:|:--:|
| SSH, RDP, VNC, Telnet and Kubernetes in the browser | ● | ● | ● |
| MySQL, PostgreSQL and Redis: web client, native client proxy, SQL log, SQL rules | ● | ● | ● |
| Built-in SSH server; native SSH / SFTP clients with short-lived tokens | ● | ● | ● |
| Access gateways (SSH tunnel, RD Gateway) | ● | ● | ● |
| File transfer and online file editing | ● | ● | ● |
| Session sharing: watch or work together in a live session | ○ | ● | ● |

| Users and sign-in | Community | Professional | Enterprise |
|---|:--:|:--:|:--:|
| Users, groups, roles; asset authorization and policies | ● | ● | ● |
| TOTP, passkey, SMS and RADIUS second factors; enforced MFA | ● | ● | ● |
| Password policy, sign-in policy, access rules by address | ● | ● | ● |
| LDAP / Active Directory | ● | ● | ● |
| Single sign-on: OIDC, WeCom, DingTalk, Feishu | ○ | ● | ● |
| Multiple organizations with isolated assets, grants and audit data | ○ | ○ | ● |

| Audit and control | Community | Professional | Enterprise |
|---|:--:|:--:|:--:|
| Session recording, live monitoring, forced disconnect | ● | ● | ● |
| Command, SQL, file, sign-in and operation logs | ● | ● | ● |
| Command filtering and alerts | ● | ● | ● |
| Recordings on S3-compatible storage | ● | ● | ● |
| Command and SQL review: run only after approval | ○ | ● | ● |
| Tickets: asset access requests and sign-in approval | ○ | ● | ● |

| Operations | Community | Professional | Enterprise |
|---|:--:|:--:|:--:|
| Scheduled jobs, batch commands | ● | ● | ● |
| Encrypted backup, signed upgrades with rollback | ● | ● | ● |
| Account automation: templates, push, password rotation, discovery | ○ | ● | ● |
| File distribution and playbooks | ○ | ● | ● |

## Our commitments

1. We will not move a feature that is already open source into a paid edition.
2. We will not limit users or assets in the Community Edition, or require
   registration or online activation.
3. Your data is yours. All editions use the same database schema, and nothing is
   deleted when a license expires: you return to the Community features. One
   exception to know about: without a license only the default organization can
   be used. The data of other organizations is kept, but cannot be viewed or
   changed until you renew.

New features may ship in paid editions only. This is a statement of product
policy; it does not amend either license.

## Moving between editions

The Community Edition does not contain the paid modules, so it cannot import a
license. To upgrade, back up, replace the image or program with the commercial
build of the same or a newer version, and import the license there. Your data
stays in place.

Professional and Enterprise use the same build; moving between them only means
importing another license.

Trials and orders: https://reallysec.com/en or info@reallysec.com.
