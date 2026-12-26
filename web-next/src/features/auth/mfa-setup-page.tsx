// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { Navigate } from "react-router"

import { BrandMark } from "@/components/brand-mark"
import { Frame, FrameDescription, FramePanel, FrameTitle } from "@/components/reui/frame"
import { Button } from "@/components/ui/button"
import { Spinner } from "@/components/ui/spinner"
import { PasskeySection, PhoneSection, useMfaStatus } from "@/features/profile/mfa-section"
import { TotpSection } from "@/features/profile/profile-page"
import { t } from "@/lib/i18n"
import { useAuth } from "./auth-context"

/** 管理员要求多因素认证、账号还没有可用的验证方式时的独立页面：开启任一方式后进入控制台 */
export function MfaSetupPage() {
  const { user, logout } = useAuth()
  const status = useMfaStatus()
  if (user && !user.needMfaSetup) return <Navigate to="/" replace />
  const s = status.data

  return (
    <div className="bg-muted/40 flex min-h-svh items-center justify-center p-4">
      <Frame className="w-full max-w-md">
        <FramePanel className="flex flex-col gap-6">
          <div className="flex flex-col gap-2">
            <BrandMark />
            <FrameTitle>{t("设置多因素认证")}</FrameTitle>
            <FrameDescription>{t("管理员要求登录时进行多因素认证，请至少开启一种验证方式。")}</FrameDescription>
          </div>
          {!s ? (
            <Spinner />
          ) : (
            <div className="flex flex-col divide-y">
              <section className="flex flex-col gap-2 pb-4" aria-label={t("身份验证器")}>
                <h2 className="text-sm font-semibold">{t("身份验证器")}</h2>
                <TotpSection enabled={false} />
              </section>
              {s.webauthnEnabled && (
                <section className="flex flex-col gap-2 py-4" aria-label={t("通行密钥")}>
                  <h2 className="text-sm font-semibold">{t("通行密钥")}</h2>
                  <PasskeySection status={s} />
                </section>
              )}
              {s.smsAvailable && (
                <section className="flex flex-col gap-2 py-4" aria-label={t("手机号")}>
                  <h2 className="text-sm font-semibold">{t("短信验证码")}</h2>
                  <PhoneSection status={s} />
                </section>
              )}
            </div>
          )}
          <Button variant="ghost" className="self-start" onClick={() => void logout()}>
            {t("退出登录")}
          </Button>
        </FramePanel>
      </Frame>
    </div>
  )
}
