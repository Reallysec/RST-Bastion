// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { useQuery } from "@tanstack/react-query"

import { api } from "@/lib/api"

// 当前用户的组织（后端 server/api/organization.go，设计见 docs/MULTI_ORG.md）。切换与管理在企业版里（src/ee/features/orgs）

export type Organization = { id: string; name: string; description: string; created: string }
export type MyOrgs = {
  /** 是否开通多组织：未开通时后端忽略 X-Org-Id，固定为默认组织 */
  enabled: boolean
  /** 当前组织 ID，全部组织视图时为 "all" */
  current: string
  defaultOrg: string
  canViewAll: boolean
  /** 是否系统级用户 */
  system: boolean
  items: Organization[]
}

/** 当前用户的组织列表与当前组织（各页面共用一个查询） */
export function useMyOrgs() {
  return useQuery({ queryKey: ["account", "orgs"], queryFn: () => api.get<MyOrgs>("/account/orgs"), retry: false, staleTime: 60_000 })
}
