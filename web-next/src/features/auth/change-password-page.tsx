// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { Navigate } from "react-router"

import { Frame, FrameDescription, FramePanel, FrameTitle } from "@/components/reui/frame"
import { Button } from "@/components/ui/button"
import { BrandMark } from "@/components/brand-mark"
import { ChangePasswordForm } from "@/features/profile/profile-page"
import { useAuth } from "./auth-context"
import { t } from "@/lib/i18n"

/** 必须先修改密码（首次登录、管理员重置或密码过期）时的独立页面，改密前不能进入其他页面 */
export function ChangePasswordPage() {
  const { user, logout } = useAuth()
  if (user && !user.needChangePassword) return <Navigate to="/" replace />
  const expired = (user?.passwordPolicy?.expireDays ?? 0) > 0

  return (
    <div className="bg-muted/40 flex min-h-svh items-center justify-center p-4">
      <Frame className="w-full max-w-md">
        <FramePanel className="flex flex-col gap-6">
          <div className="flex flex-col gap-2">
            <BrandMark />
            <FrameTitle>{t("修改密码")}</FrameTitle>
            <FrameDescription>
              {expired
                ? t("你的密码需要修改（首次登录、管理员重置或已超过有效期）。修改后请使用新密码重新登录。")
                : t("你的密码由管理员设置或为初始密码，请先改成只有你知道的密码。修改后请使用新密码重新登录。")}
            </FrameDescription>
          </div>
          <ChangePasswordForm />
          <Button variant="ghost" className="self-start" onClick={() => void logout()}>
            {t("退出登录")}
          </Button>
        </FramePanel>
      </Frame>
    </div>
  )
}
