# RST Bastion Editions

[中文](EDITIONS.zh-CN.md)

RST Bastion is open core. The **Community Edition** is the open-source core. The
**Professional Edition** adds what an IT department needs for approvals and
company sign-in, and the **Enterprise Edition** adds multiple organizations. A
14-day trial unlocks the paid features.

● included · ○ not included

| Access | Community | Professional | Enterprise |
|---|:--:|:--:|:--:|
| SSH, RDP, VNC, Telnet and Kubernetes in the browser | ● | ● | ● |
| MySQL, PostgreSQL and Redis: web client and native client proxy | ● | ● | ● |
| Native SSH and SFTP clients, with short-lived tokens or public keys | ● | ● | ● |
| Access gateways: SSH tunnel, RD Gateway | ● | ● | ● |
| File upload, download and online editing | ● | ● | ● |
| Session sharing: watch or work together in a live session | ○ | ● | ● |

| Authentication | Community | Professional | Enterprise |
|---|:--:|:--:|:--:|
| Local accounts and password policy | ● | ● | ● |
| LDAP / Active Directory | ● | ● | ● |
| RADIUS sign-in | ● | ● | ● |
| MFA: authenticator apps and passkeys | ● | ● | ● |
| MFA: SMS and RADIUS | ● | ● | ● |
| Enforced MFA by role or group | ● | ● | ● |
| Sign-in limits by source address and time | ● | ● | ● |
| Single sign-on: OIDC | ○ | ● | ● |
| WeCom, DingTalk and Feishu sign-in | ○ | ● | ● |
| Sign-in approval | ○ | ● | ● |

| Authorization | Community | Professional | Enterprise |
|---|:--:|:--:|:--:|
| Users, groups and custom roles | ● | ● | ● |
| Grants by user, group, asset and account | ● | ● | ● |
| Separate control of upload, download, copy and paste | ● | ● | ● |
| Command and SQL filtering and alerts | ● | ● | ● |
| Command and SQL review: run only after approval | ○ | ● | ● |
| Tickets to request asset access | ○ | ● | ● |
| Multiple organizations with isolated assets, grants and audit data | ○ | ○ | ● |

| Account management | Community | Professional | Enterprise |
|---|:--:|:--:|:--:|
| Several accounts per asset, shared credentials, encrypted storage | ● | ● | ● |
| Account templates and account push | ○ | ● | ● |
| Automatic password rotation | ○ | ● | ● |
| Account discovery | ○ | ● | ● |

| Audit | Community | Professional | Enterprise |
|---|:--:|:--:|:--:|
| Session recording and replay | ● | ● | ● |
| Live monitoring and forced disconnect | ● | ● | ● |
| Command, SQL and file transfer logs | ● | ● | ● |
| Sign-in and operation logs | ● | ● | ● |
| Recordings in S3-compatible object storage | ● | ● | ● |
| Block manual deletion of audit records | ● | ● | ● |
| Log forwarding to a log server (syslog) | ● | ● | ● |
| Compliance reports: print, export, monthly email | ○ | ● | ● |

| Operations | Community | Professional | Enterprise |
|---|:--:|:--:|:--:|
| Scheduled jobs and batch commands | ● | ● | ● |
| File distribution and playbooks | ○ | ● | ● |
| In-app, email and webhook notifications | ● | ● | ● |
| Encrypted backup and restore | ● | ● | ● |

| Deployment and service | Community | Professional | Enterprise |
|---|:--:|:--:|:--:|
| License | [AGPL-3.0](LICENSE) | [Commercial](LICENSE-COMMERCIAL.md) | [Commercial](LICENSE-COMMERCIAL.md) |
| Users | Unlimited | Unlimited | Unlimited |
| Assets | Unlimited | By license; going over only shows a reminder | Unlimited |
| Nodes | Unlimited | 1 | 1 by default, more available |
| Offline license for isolated networks | Not needed | Yes | Yes |
| Upgrades | Build it yourself, upgrade manually | One click in the console, automatic rollback | One click in the console, automatic rollback |
| Support | GitHub community | As agreed in the order | As agreed in the order |
| Term | No expiry | By license | By license |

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
