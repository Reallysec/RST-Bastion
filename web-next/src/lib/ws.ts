// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { orgStore } from "./api"

/** WebSocket 地址（走 /api 前缀），不带查询参数 */
export function wsBase(path: string) {
  const proto = window.location.protocol === "https:" ? "wss:" : "ws:"
  return `${proto}//${window.location.host}/api${path}`
}

/**
 * WebSocket 的查询参数。令牌不放在 URL 里：浏览器握手时自动带上服务端下发的 HttpOnly Cookie
 * （见 server/api/token_cookie.go），后端同时校验 Origin。握手不能带请求头，当前组织放在查询参数 orgId 里。
 */
export function wsQuery(query: Record<string, string | number> = {}) {
  const params = new URLSearchParams(Object.entries(query).map(([k, v]) => [k, String(v)]))
  const org = orgStore.get()
  if (org) params.set("orgId", org)
  return params.toString()
}

/**
 * 完整的 WebSocket 地址。Guacamole.WebSocketTunnel 会自己在地址后拼接 "?" + connect 参数，
 * 不能用这个函数，要用 wsBase 作地址、wsQuery 作 connect 参数。
 */
export function wsUrl(path: string, query: Record<string, string | number> = {}) {
  const q = wsQuery(query)
  return q ? `${wsBase(path)}?${q}` : wsBase(path)
}
