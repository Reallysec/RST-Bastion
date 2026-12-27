// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { api, type Page } from "@/lib/api"
import { t } from "@/lib/i18n"

export type SessionRow = {
  id: string
  protocol: string
  ip: string
  port: number
  username: string
  assetId: string
  assetName: string
  creator: string
  creatorName: string
  clientIp: string
  status: "connecting" | "connected" | "disconnected" | string
  /** 历史会话："1" 表示有录像 */
  recording: string
  /** 录像已到保留时长并删除 */
  recordingExpired?: boolean
  connectedTime: string
  disconnectedTime: string
  code: number
  message: string
  /** native/terminal 为字符终端录像（asciicast），其余为 Guacamole 录像 */
  mode: string
  reviewed: boolean
  commandCount: number
}

export const sessionApi = {
  paging: (q: Record<string, string | number | undefined>, signal?: AbortSignal) =>
    api.get<Page<SessionRow>>("/sessions/paging", q, signal),
  disconnect: (ids: string[]) => api.post<null>(`/sessions/${ids.map(encodeURIComponent).join(",")}/disconnect`),
  remove: (ids: string[]) => api.del<null>(`/sessions/${ids.map(encodeURIComponent).join(",")}`),
  clear: () => api.post<null>("/sessions/clear"),
  reviewed: (ids: string[]) => api.post<null>(`/sessions/${ids.map(encodeURIComponent).join(",")}/reviewed`),
  unreviewed: (ids: string[]) => api.post<null>(`/sessions/${ids.map(encodeURIComponent).join(",")}/unreviewed`),
  reviewedAll: () => api.post<null>("/sessions/reviewed"),
}

export function isTerminalMode(mode: string) {
  return mode === "native" || mode === "terminal"
}

export function blankTime(v: string) {
  return v && !v.startsWith("0001") ? v : "—"
}

/** 会话时长（秒），未结束则计算到当前 */
export function durationText(start: string, end?: string) {
  const s = Date.parse(start.replace(" ", "T"))
  const e = end && !end.startsWith("0001") ? Date.parse(end.replace(" ", "T")) : Date.now()
  if (Number.isNaN(s) || Number.isNaN(e) || e < s) return "—"
  const sec = Math.floor((e - s) / 1000)
  const h = Math.floor(sec / 3600)
  const m = Math.floor((sec % 3600) / 60)
  const r = sec % 60
  return h > 0 ? t("{h}时{m}分", { h, m }) : m > 0 ? t("{m}分{r}秒", { m, r }) : t("{r}秒", { r })
}

export function playbackPath(s: SessionRow) {
  const params = new URLSearchParams({ sessionId: s.id, mode: s.mode, name: s.assetName ?? "" })
  return `/audit/playback?${params}`
}

export function monitorPath(s: SessionRow) {
  const params = new URLSearchParams({ sessionId: s.id, mode: s.mode, name: s.assetName ?? "" })
  return `/audit/monitor?${params}`
}

/** 数据库会话（网页 SQL 客户端 / 原生客户端代理）：没有录像，实时监控显示语句流 */
export function isDbMode(mode: string) {
  return mode === "db" || mode === "db-native"
}
