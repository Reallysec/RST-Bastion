// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import type { KnownHost } from "@/components/host-key-dialog"
import { api, type Page } from "@/lib/api"

export type Protocol = "ssh" | "rdp" | "vnc" | "telnet" | "kubernetes" | DbProtocol
/** 数据库资产，经网页 SQL 客户端或原生客户端代理访问 */
export type DbProtocol = "mysql" | "postgresql" | "redis"
export const DB_PROTOCOLS: readonly string[] = ["mysql", "postgresql", "redis"]
export const isDatabase = (protocol: string) => DB_PROTOCOLS.includes(protocol)
export type AccountType = "custom" | "credential" | "private-key"

export const PROTOCOLS: { value: Protocol; label: string; port: number }[] = [
  { value: "ssh", label: "SSH", port: 22 },
  { value: "rdp", label: "RDP", port: 3389 },
  { value: "vnc", label: "VNC", port: 5900 },
  { value: "telnet", label: "Telnet", port: 23 },
  { value: "kubernetes", label: "Kubernetes", port: 6443 },
  { value: "mysql", label: "MySQL", port: 3306 },
  { value: "postgresql", label: "PostgreSQL", port: 5432 },
  { value: "redis", label: "Redis", port: 6379 },
]

export type AssetRow = {
  id: string
  name: string
  description: string
  ip: string
  protocol: Protocol | string
  port: number
  active: boolean
  activeMessage: string
  created: string
  lastAccessTime: string
  tags: string
  owner: string
  ownerName: string
}

/** GET /assets/:id：密钥字段为空，xxxSet 表示是否已设置 */
export type AssetDetail = {
  id: string
  name: string
  protocol: Protocol
  ip: string
  port: number
  accountType: AccountType
  username: string
  password: string
  privateKey: string
  passphrase: string
  passwordSet?: boolean
  privateKeySet?: boolean
  passphraseSet?: boolean
  credentialId: string
  accessGatewayId: string
  tags: string
  description: string
  /** 协议扩展属性，如 RDP 的 domain */
  [attr: string]: unknown
}

export type AssetInput = {
  name: string
  protocol: Protocol
  ip: string
  port: number
  accountType: AccountType
  username?: string
  password?: string
  privateKey?: string
  passphrase?: string
  credentialId?: string
  accessGatewayId?: string
  tags?: string
  description?: string
  [attr: string]: unknown
}

export type Option = { id: string; name: string }

export const assetApi = {
  paging: (query: Record<string, string | number | undefined>, signal?: AbortSignal) =>
    api.get<Page<AssetRow>>("/assets/paging", query, signal),
  get: (id: string) => api.get<AssetDetail>(`/assets/${id}`),
  create: (input: AssetInput) => api.post<null>("/assets", input),
  update: (id: string, input: AssetInput) => api.put<null>(`/assets/${id}`, input),
  remove: (ids: string[]) => api.del<null>(`/assets/${ids.map(encodeURIComponent).join(",")}`),
  /** 清除记录的 SSH 主机密钥，下次连接时重新记录 */
  resetHostKey: (id: string) => api.del<null>(`/assets/${encodeURIComponent(id)}/host-key`),
  hostKey: (id: string) => api.get<KnownHost | null>(`/assets/${encodeURIComponent(id)}/host-key`),
  tcping: (id: string) => api.post<{ active: boolean; message: string }>(`/assets/${id}/tcping`),
  credentials: () => api.get<Option[]>("/credentials"),
  gateways: () => api.get<Option[]>("/access-gateways"),
}

/** 后端用 "-" 表示空值 */
export function blank(v: unknown): string {
  return typeof v === "string" && v !== "-" ? v : ""
}

/** 资产上的其他账号（GET /assets/:id/accounts，不含密钥） */
export type AssetAccount = {
  id: string
  assetId: string
  name: string
  accountType: AccountType | string
  username: string
  credentialId: string
  description: string
  passwordSet: boolean
  privateKeySet: boolean
  created: string
  templateId?: string
  /** 空：手工添加；template；discovered */
  source?: string
  privileged?: boolean
  unmanaged?: boolean
  pushStatus?: string
  pushedAt?: string
  rotateStatus?: string
  rotatedAt?: string
}

export type AssetAccountInput = {
  name: string
  accountType: AccountType
  username: string
  password: string
  privateKey: string
  passphrase: string
  credentialId: string
  description: string
  privileged: boolean
}

/** 接入时可选的账号；默认账号的 id 为空字符串 */
export type AccountOption = { id: string; name: string; username: string }

export const assetAccountApi = {
  list: (assetId: string) => api.get<AssetAccount[]>(`/assets/${encodeURIComponent(assetId)}/accounts`),
  create: (assetId: string, input: AssetAccountInput) => api.post<null>(`/assets/${encodeURIComponent(assetId)}/accounts`, input),
  update: (assetId: string, id: string, input: AssetAccountInput) =>
    api.put<null>(`/assets/${encodeURIComponent(assetId)}/accounts/${encodeURIComponent(id)}`, input),
  remove: (assetId: string, id: string) => api.del<null>(`/assets/${encodeURIComponent(assetId)}/accounts/${encodeURIComponent(id)}`),
  /** 当前用户在该资产上可用的账号（按授权过滤） */
  options: (assetId: string) => api.get<AccountOption[]>(`/worker/assets/${encodeURIComponent(assetId)}/accounts`),
}

/** 资产节点（GET /asset-nodes 按树的先序返回，path 为完整路径） */
export type NodeView = { id: string; parentId: string; name: string; sort: number; path: string; assetCount: number }

export const nodeApi = {
  tree: () => api.get<NodeView[]>("/asset-nodes"),
  create: (input: { name: string; parentId: string }) => api.post<NodeView>("/asset-nodes", input),
  update: (id: string, input: { name: string; parentId: string }) => api.put<null>(`/asset-nodes/${encodeURIComponent(id)}`, input),
  remove: (id: string) => api.del<null>(`/asset-nodes/${encodeURIComponent(id)}`),
}
