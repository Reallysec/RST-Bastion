// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

// 清空并重建 e2e 后端的数据目录：node e2e/reset-dir.mjs <dir>
import { mkdirSync, rmSync } from "node:fs"

const dir = process.argv[2]
if (!dir) {
  console.error("usage: node e2e/reset-dir.mjs <dir>")
  process.exit(1)
}
rmSync(dir, { recursive: true, force: true })
mkdirSync(dir, { recursive: true })
