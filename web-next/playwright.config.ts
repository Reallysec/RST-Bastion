// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { defineConfig, devices } from "@playwright/test"
import { fileURLToPath } from "node:url"

// 路径用 fileURLToPath，命令里不用 rm / mkdir / VAR=x 前缀，Windows 和 Linux 都能跑。
const root = fileURLToPath(new URL("..", import.meta.url))
const data = fileURLToPath(new URL("./.e2e-data", import.meta.url))
const resetDir = fileURLToPath(new URL("./e2e/reset-dir.mjs", import.meta.url))

export default defineConfig({
  testDir: "./e2e",
  timeout: 60_000,
  expect: { timeout: 15_000 },
  fullyParallel: false,
  workers: 1,
  use: {
    baseURL: "http://127.0.0.1:4173",
    locale: "zh-CN",
    trace: "retain-on-failure",
  },
  projects: [{ name: "chromium", use: { ...devices["Desktop Chrome"] } }],
  webServer: [
    {
      command: `node "${resetDir}" "${data}" && go run -tags ee . --db sqlite --sqlite.file "${data}/next-terminal.db" --server.addr 127.0.0.1:8088 --sshd.enable=false`,
      cwd: root,
      env: { INIT_ADMIN_PASSWORD: "audit-pass-1" },
      url: "http://127.0.0.1:8088/healthz",
      timeout: 180_000,
      reuseExistingServer: false,
    },
    {
      command: "npm run dev -- --host 127.0.0.1 --port 4173 --strictPort",
      url: "http://127.0.0.1:4173",
      timeout: 60_000,
      reuseExistingServer: false,
    },
  ],
})
