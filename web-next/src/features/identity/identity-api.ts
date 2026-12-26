// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { api, request, type Page } from "@/lib/api"
import { t } from "@/lib/i18n"

type Q = Record<string, string | number | undefined>
const ids = (list: string[]) => list.map(encodeURIComponent).join(",")

// ── 用户 ──

export type UserType = "admin" | "user"
export type UserRow = {
  id: string
  username: string
  nickname: string
  mail: string
  /** 接收短信验证码的手机号 */
  phone?: string
  online: boolean
  status: "enabled" | "disabled"
  created: string
  type: UserType | string
  source: string
  /** 后端已脱敏为 "1"（已开启）/"0" */
  totpSecret: string
}
export type UserDetail = Omit<UserRow, "totpSecret"> & { roles: string[] | null }
export type UserInput = {
  username: string
  nickname: string
  mail?: string
  phone?: string
  type: UserType
  roles: string[]
  password?: string
}

export const userApi = {
  paging: (q: Q, signal?: AbortSignal) => api.get<Page<UserRow>>("/users/paging", q, signal),
  all: () => api.get<{ id: string; nickname: string }[]>("/users"),
  get: (id: string) => api.get<UserDetail>(`/users/${id}`),
  create: (v: UserInput) => api.post<unknown>("/users", v),
  update: (id: string, v: UserInput) => api.put<null>(`/users/${id}`, v),
  setStatus: (id: string, status: "enabled" | "disabled") =>
    request<null>("PATCH", `/users/${id}/status`, { query: { status } }),
  remove: (list: string[]) => api.del<null>(`/users/${ids(list)}`),
  changePassword: (list: string[], password: string) => api.form<string>(`/users/${ids(list)}/change-password`, { password }),
  resetTotp: (list: string[]) => api.post<string>(`/users/${ids(list)}/reset-totp`),
}

// ── 用户组 ──

export type UserGroupRow = { id: string; name: string; created: string; assetCount: number }
export type UserGroupDetail = { id: string; name: string; created: string; members: { id: string; name: string }[] | null }

export const userGroupApi = {
  paging: (q: Q, signal?: AbortSignal) => api.get<Page<UserGroupRow>>("/user-groups/paging", q, signal),
  all: () => api.get<{ id: string; name: string }[]>("/user-groups"),
  get: (id: string) => api.get<UserGroupDetail>(`/user-groups/${id}`),
  create: (v: { name: string; members: string[] }) => api.post<unknown>("/user-groups", v),
  update: (id: string, v: { name: string; members: string[] }) => api.put<null>(`/user-groups/${id}`, v),
  remove: (list: string[]) => api.del<null>(`/user-groups/${ids(list)}`),
}

// ── 角色 ──

export type RoleRow = {
  id: string
  name: string
  type: "default" | "new" | string
  deletable: boolean
  modifiable: boolean
  created: string
  /** 所属组织：空为内置/共享角色，否则为该组织的自定义角色（docs/MULTI_ORG.md 1.5） */
  orgId?: string
}
export type RoleMenuRef = { menuId: string; checked: boolean }
export type RoleDetail = RoleRow & { menus: RoleMenuRef[] | null }
export type TreeMenu = { title: string; key: string; children: TreeMenu[] | null }

export const roleApi = {
  paging: (q: Q, signal?: AbortSignal) => api.get<Page<RoleRow>>("/roles/paging", q, signal),
  all: () => api.get<RoleRow[]>("/roles"),
  get: (id: string) => api.get<RoleDetail>(`/roles/${id}`),
  create: (v: { name: string; menus: RoleMenuRef[] }) => api.post<string>("/roles", v),
  update: (id: string, v: { name: string; menus: RoleMenuRef[] }) => api.put<string>(`/roles/${id}`, v),
  remove: (list: string[]) => api.del<null>(`/roles/${ids(list)}`),
  menus: () => api.get<TreeMenu[]>("/menus"),
}

// ── 授权策略 ──

export const STRATEGY_FLAGS = [
  { key: "upload", label: t("上传") },
  { key: "download", label: t("下载") },
  { key: "edit", label: t("编辑") },
  { key: "delete", label: t("删除") },
  { key: "rename", label: t("重命名") },
  { key: "createDir", label: t("创建文件夹") },
  { key: "copy", label: t("复制") },
  { key: "paste", label: t("粘贴") },
] as const
export type StrategyFlag = (typeof STRATEGY_FLAGS)[number]["key"]
export type Strategy = { id: string; name: string; created: string } & Record<StrategyFlag, boolean>
export type StrategyInput = { name: string } & Record<StrategyFlag, boolean>

export const strategyApi = {
  paging: (q: Q, signal?: AbortSignal) => api.get<Page<Strategy>>("/strategies/paging", q, signal),
  all: () => api.get<Strategy[]>("/strategies"),
  get: (id: string) => api.get<Strategy>(`/strategies/${id}`),
  create: (v: StrategyInput) => api.post<unknown>("/strategies", v),
  update: (id: string, v: StrategyInput) => api.put<null>(`/strategies/${id}`, v),
  remove: (list: string[]) => api.del<null>(`/strategies/${ids(list)}`),
}

// ── 命令过滤 ──

export type CommandRuleType = "command" | "regexp"
export type CommandRuleAction = "reject" | "allow" | "review" | "alert"
export type CommandFilterRow = { id: string; name: string; created: string; ruleCount: number }
export type CommandFilterRule = {
  id: string
  commandFilterId: string
  type: CommandRuleType
  command: string
  action: CommandRuleAction
  priority: number
  enabled: boolean
  created: string
}
export type CommandFilterDetail = { id: string; name: string; created: string; rules: CommandFilterRule[] }
export type CommandFilterRuleInput = Pick<CommandFilterRule, "type" | "command" | "action" | "priority" | "enabled">

export const commandFilterApi = {
  paging: (q: Q, signal?: AbortSignal) => api.get<Page<CommandFilterRow>>("/command-filters/paging", q, signal),
  all: () => api.get<{ id: string; name: string }[]>("/command-filters"),
  get: (id: string) => api.get<CommandFilterDetail>(`/command-filters/${id}`),
  create: (name: string) => api.post<{ id: string }>("/command-filters", { name }),
  update: (id: string, name: string) => api.put<null>(`/command-filters/${id}`, { name }),
  remove: (list: string[]) => api.del<null>(`/command-filters/${ids(list)}`),
  createRule: (commandFilterId: string, v: CommandFilterRuleInput) => api.post<unknown>("/command-filter-rules", { ...v, commandFilterId }),
  updateRule: (id: string, v: CommandFilterRuleInput) => api.put<null>(`/command-filter-rules/${id}`, v),
  removeRule: (id: string) => api.del<null>(`/command-filter-rules/${encodeURIComponent(id)}`),
}
