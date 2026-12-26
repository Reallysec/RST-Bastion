// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { api, orgHeader, tokenStore } from "@/lib/api"

export type AccessSession = {
  id: string
  upload: string
  download: string
  delete: string
  rename: string
  edit: string
  createDir: string
  storageId: string
  fileSystem: string
  copy: string
  paste: string
}

/** 会话的文件权限来自授权策略（"1" 为允许） */
export function sessionFilePerms(s: AccessSession) {
  return {
    upload: s.upload === "1",
    download: s.download === "1",
    delete: s.delete === "1",
    rename: s.rename === "1",
    edit: s.edit === "1",
    mkdir: s.createDir === "1",
  }
}

/** mode：native 由后端直连 SSH（Web 终端）；guacd 走 Guacamole（RDP/VNC/Telnet/K8s 及图形化 SSH） */
/** accountId：资产上的账号，空字符串为默认账号 */
export function createSession(assetId: string, mode: "native" | "guacd", accountId = "") {
  const q = new URLSearchParams({ assetId, mode })
  if (accountId) q.set("accountId", accountId)
  return api.post<AccessSession>(`/sessions?${q.toString()}`)
}

export function markConnected(sessionId: string) {
  return api.post<null>(`/sessions/${sessionId}/connect`)
}

/** 隧道还没建立就离开页面时删掉未连接会话。keepalive 让关闭标签页时请求也能发出。重复调用是安全的。 */
export function cancelUnusedSession(sessionId: string) {
  const headers: Record<string, string> = { "X-Requested-With": "XMLHttpRequest", ...orgHeader() }
  const token = tokenStore.get()
  if (token) headers[tokenStore.key] = token
  void fetch(`/api/sessions/${encodeURIComponent(sessionId)}/cancel`, {
    method: "POST",
    headers,
    keepalive: true,
  }).catch(() => {})
}

export function accessPath(asset: { id: string; name: string; protocol: string }) {
  const params = new URLSearchParams({ assetId: asset.id, name: asset.name, protocol: asset.protocol })
  if (["mysql", "postgresql", "redis"].includes(asset.protocol)) return `/access/database?${params}`
  return asset.protocol === "ssh" ? `/access/terminal?${params}` : `/access/desktop?${params}`
}
