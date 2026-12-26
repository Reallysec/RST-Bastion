// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { Navigate, Outlet, useLocation } from "react-router"

import { Spinner } from "@/components/ui/spinner"
import { useAuth } from "@/features/auth/auth-context"

export function RequireAuth() {
  const { user, isLoading } = useAuth()
  const location = useLocation()

  if (isLoading) {
    return (
      <div className="flex min-h-svh items-center justify-center">
        <Spinner className="size-5" />
      </div>
    )
  }
  if (!user) return <Navigate to="/login" replace state={{ from: location.pathname + location.search }} />
  // 必须先修改密码时，除改密页外一律转过去（后端同样只放行改密接口）
  if (user.needChangePassword && location.pathname !== "/change-password") return <Navigate to="/change-password" replace />
  // 管理员要求多因素认证但还没有可用的验证方式：先完成设置（后端同样只放行设置相关接口）
  if (!user.needChangePassword && user.needMfaSetup && location.pathname !== "/mfa-setup") return <Navigate to="/mfa-setup" replace />
  return <Outlet />
}
