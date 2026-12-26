# Contributing to RST Bastion

[中文](#参与贡献)

Bug reports, feature requests and pull requests are welcome.

- **Security issues** go to the private channel in [SECURITY.md](SECURITY.md), not
  to public issues.
- For anything bigger than a small fix, open an issue first so we can agree on the
  approach.
- Features of the paid editions are developed outside this repository. Pull
  requests here change the open-source core only.

## Development

You need Go 1.26, Node.js 22 and Docker (for guacd, which serves RDP and VNC).

```bash
(cd web-next && npm ci && npm run build)   # the server embeds the built console
go run .                                   # config.yml is set up for local development
(cd web-next && npm run dev)               # console with hot reload, proxies /api to :8088
```

| Path | Contents |
|---|---|
| `server/` | Go server: `api`, `service`, `repository`, `model`, `sshd`, `dbproxy` |
| `web-next/` | React console |
| `cmd/` | upgrade helper and release signing tool |
| `deploy/`, `guacd/` | installation package and images |

Code comments and commit messages are in Chinese or English. User-facing text is
written in Chinese and translated in `web-next/src/locales/en`; see
[docs/I18N.md](docs/I18N.md).

Before opening a pull request, run `scripts/verify.sh`. `THIRD-PARTY-NOTICES.md` is
generated when a release is published; you do not need to update it.

## Pull requests

- One change per pull request. Say what changed, why, and how you tested it.
- Commit messages: `<type>: <description>`, where type is `feat`, `fix`,
  `refactor`, `docs`, `test`, `chore`, `perf` or `ci`.
- New source files start with the SPDX header used in the other files.
- If an AI tool wrote part of the change, review it as your own work and say so in
  the description.

This repository is published from an internal tree. An accepted pull request is
applied there with your authorship and appears here with the next release.

## Contributor License Agreement

Before we can accept your first pull request you need to sign the
[Contributor License Agreement](CLA.md); a comment on the pull request tells you
how. You keep the copyright. The CLA lets us offer your contribution under both the
AGPL and the commercial license.

By taking part you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md).

---

## 参与贡献

欢迎提交缺陷报告、功能建议和拉取请求（PR）。

- **安全问题**请按 [SECURITY.md](SECURITY.md) 私下报告，不要发公开 issue。
- 小修小改以外的改动，请先开 issue 商量方案。
- 付费版的功能不在本仓库开发，这里的 PR 只改开源核心。
- 开发环境和目录结构见上文。提 PR 前执行 `scripts/verify.sh`。`THIRD-PARTY-NOTICES.md` 在发布时生成，
  不需要手动更新。
- 每个 PR 只做一件事，写清改了什么、为什么、怎么测的。提交信息格式 `<type>: <描述>`，新源码文件带 SPDX
  文件头。用了 AI 工具的部分请当作自己的代码审过，并在描述里说明。
- 本仓库由内部代码树导出。接受的 PR 会保留你的署名合入内部代码树，随下一个版本出现在这里。
- **首次贡献前需签署[《贡献者许可协议》](CLA.md)**，PR 下的评论会说明签署方式。著作权仍归你所有，协议让我们
  能同时以 AGPL 和商业许可提供你的贡献。
