# Security Policy

## Reporting a vulnerability

**Do not open a public issue for security problems.**

Report privately through GitHub:
**Security → Advisories → Report a vulnerability** on this repository
(https://github.com/Reallysec/RST-Bastion/security/advisories/new), or email
security@reallysec.com.

Please include the affected version (System settings → Upgrade, or `BASTION_VERSION` in `.env`),
steps to reproduce, and the impact you observed. We aim to acknowledge reports within 3 business
days and will keep you updated until a fix is released. We are happy to credit reporters in the
release notes unless you prefer to stay anonymous.

## Supported versions

Security fixes are made on the latest release. Please upgrade before reporting, if you can.

## Scope

In scope: the source code in this repository, the RST Bastion packages and images published by Reallysec (including the Professional and Enterprise Editions), the default configuration `install.sh` generates, and the signed update mechanism.

Out of scope: deployments that changed the defaults insecurely (for example trusting forwarded headers from a whole network, or making the `data/` directory readable to others), and third-party services RST Bastion integrates with.

---

# 安全策略

**安全问题请不要开公开 issue。** 请在本仓库的 **Security → Advisories → Report a vulnerability**
私下提交（链接见上），或发邮件至 security@reallysec.com。附上受影响的版本（系统设置 › 升级，或 `.env` 里的 `BASTION_VERSION`）、复现步骤和影响。我们争取 3 个工作日内确认，并持续同步进展直到修复
发布；除非你希望匿名，我们会在发布说明里致谢。

安全修复发布在最新版本上。范围：本仓库的源代码、Reallysec 发布的安装包和镜像（含专业版、企业版）、`install.sh` 生成的默认配置、签名更新机制；不含以不安全方式改动默认值的部署（如信任整个网段的转发头、让其他用户能读取 `data/` 目录）以及 RST Bastion 所集成的第三方服务。
