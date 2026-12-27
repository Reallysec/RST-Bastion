// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { useCallback } from "react"
import { useQuery } from "@tanstack/react-query"

import { api } from "@/lib/api"

// 与后端 server/license 一致；community 是不含授权功能的构建
export type LicenseStatus = {
  edition: "community" | "free" | "trial" | "professional" | "enterprise"
  state: "unlicensed" | "active" | "expired" | "revoked" | "invalid"
  message?: string
  warning?: string
  mode?: string
  lastSyncAt?: string
  licenseId?: string
  customer?: string
  expiresAt?: string
  features: string[]
  maxAssets: number
  maxUsers: number
  usage: { assets: number; users: number }
  version: string
  fingerprint?: string
  fingerprintError?: string
}

/** 需要授权的功能；其余功能在所有版本里都可用 */
export type Feature = "sso" | "account_automation" | "tickets" | "command_review" | "file_distribution" | "session_sharing" | "multi_org" | "compliance_reports"

/**
 * 页面上的授权提示与禁用态。读不到授权状态（如角色没有授权页权限）时不禁用任何东西，
 * 以后端的检查为准。
 */
export function useLicense() {
  const query = useQuery({ queryKey: ["license"], queryFn: () => api.get<LicenseStatus>("/license"), retry: false, staleTime: 60_000 })
  const s = query.data
  // 授权状态不变时引用保持不变，可以放进 useMemo 的依赖
  const missing = useCallback((f: Feature) => !!s && !s.features.includes(f), [s])
  return {
    status: s,
    missing,
    /** 资产数超出购买的数量：只提醒，不限制使用 */
    assetsOver: !!s && s.maxAssets >= 0 && s.usage.assets > s.maxAssets,
  }
}
