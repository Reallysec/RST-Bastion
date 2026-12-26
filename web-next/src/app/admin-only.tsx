// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { Navigate, Outlet } from "react-router"

import { useAuth } from "@/features/auth/auth-context"

/** 管理端页面：普通用户进入时转到自己的工作台，而不是看到一堆 403 */
export function AdminOnly() {
  const { user } = useAuth()
  if (user?.type === "user") return <Navigate to="/my/assets" replace />
  return <Outlet />
}
