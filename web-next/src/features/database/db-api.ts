// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import type { MfaProof } from "@/features/profile/mfa-section"
import { api, type Page } from "@/lib/api"

// 与后端 server/dbproxy 一致

export type DbSession = { id: string; protocol: string; export: boolean; copy: boolean }

export type ConnectedInfo = {
  protocol: string
  database: string
  version: string
  username: string
  maxRows: number
  maxRowsMax: number
  timeout: number
  timeoutMax: number
  export: boolean
}

export type Column = { name: string; type: string }

export type Result = {
  statement: string
  kind: "rows" | "exec" | "reply" | "error" | "blocked"
  columns?: Column[]
  rows?: (string | number | boolean | null)[][]
  truncated?: boolean
  affected: number
  reply?: string
  error?: string
  durationMs: number
}

export type Entry = { name: string; type?: string }

export type Reply = {
  id: number
  error?: string
  results?: Result[]
  entries?: Entry[]
  database?: string
  csv?: string
}

export type ProxyInfo = { host: string; mysql: number; postgresql: number; redis: number; tls: boolean; ttl: number; maxUses: number }

export type NativeToken = {
  protocol: string
  host: string
  port: number
  username: string
  password: string
  database: string
  tls: boolean
  expiresAt: number
  maxUses: number
}

export type DbStatement = {
  id: string
  sessionId: string
  userId: string
  userName: string
  assetId: string
  assetName: string
  clientIp: string
  username: string
  protocol: string
  source: "web" | "native"
  database: string
  statement: string
  truncated: boolean
  /** 语句全文的 SHA-256 */
  digest?: string
  /** 命中复核规则时的复核结果：approved、rejected、timeout、canceled */
  review?: string
  action: string
  blocked: boolean
  rows: number
  durationMs: number
  error: string
  created: string
}

export const dbApi = {
  createSession: (assetId: string, accountId = "") => {
    const q = new URLSearchParams({ assetId })
    if (accountId) q.set("accountId", accountId)
    return api.post<DbSession>(`/worker/db/sessions?${q}`)
  },
  proxy: () => api.get<ProxyInfo>("/worker/db/proxy"),
  issueToken: (assetId: string, accountId: string, mfa?: MfaProof) => api.post<NativeToken>("/worker/db/tokens", { assetId, accountId, mfa }),
  revokeTokens: (assetId: string) => api.del<{ revoked: number }>(`/worker/db/tokens?assetId=${encodeURIComponent(assetId)}`),
  statements: (q: Record<string, string | number | undefined>, signal?: AbortSignal) =>
    api.get<Page<DbStatement>>("/db-statements/paging", q, signal),
}

/** 消息类型（首字符），与 server/dbproxy/web.go 一致 */
export const DB_MSG = { Closed: "0", Connected: "1", Ping: "4", Reply: "7", Review: "8" } as const

/** 语句等待复核（之后仍以 Reply 回复该请求的结果）：statement 是审批人看到、通过后执行的文本 */
export type ReviewPending = { id: number; ticketId: string; statement: string }
