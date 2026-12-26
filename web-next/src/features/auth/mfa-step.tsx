// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { useEffect, useState, type FormEvent } from "react"
import { AlertCircleIcon, FingerprintIcon, MessageSquareIcon } from "lucide-react"

import { Alert, AlertDescription } from "@/components/reui/alert"
import { Button } from "@/components/ui/button"
import { Field, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { InputOTP, InputOTPGroup, InputOTPSlot } from "@/components/ui/input-otp"
import { Spinner } from "@/components/ui/spinner"
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { api, ApiError } from "@/lib/api"
import { t } from "@/lib/i18n"
import { getPasskey, passkeyError } from "@/lib/webauthn"
import { reviewPendingOf } from "./login-review"
import type { LoginResponse, LoginReviewPending, MfaChallenge, MfaMethod } from "./types"

export const MFA_LABEL: Record<MfaMethod, () => string> = {
  webauthn: () => t("通行密钥"),
  totp: () => t("身份验证器"),
  sms: () => t("短信验证码"),
  radius: () => t("动态口令"),
}

/** 凭据失效（过期、用尽尝试次数）时只能回到第一步 */
const TICKET_GONE = ["验证已过期，请重新登录", "尝试次数过多，请重新登录", "登录失败次数过多，请等待5分钟后再试"]

function SixDigits({ value, onChange, onComplete, label }: { value: string; onChange: (v: string) => void; onComplete: (v: string) => void; label: string }) {
  return (
    <div className="flex justify-center">
      <InputOTP
        maxLength={6}
        value={value}
        onChange={(v) => {
          onChange(v)
          if (v.length === 6) onComplete(v)
        }}
        autoFocus
        aria-label={label}
        data-testid="mfa-code"
      >
        <InputOTPGroup>
          {Array.from({ length: 6 }, (_, i) => (
            <InputOTPSlot key={i} index={i} />
          ))}
        </InputOTPGroup>
      </InputOTP>
    </div>
  )
}

/** 登录第二步：按服务端给出的可选方式验证（通行密钥、身份验证器、短信、RADIUS 动态口令） */
/** onReview：第二因素通过但登录策略要求审批（code 102），交给登录页显示等待审批 */
export function MfaStep({
  challenge,
  onDone,
  onBack,
  onReview,
}: {
  challenge: MfaChallenge
  onDone: (res: LoginResponse) => void
  onBack: (error?: string) => void
  onReview?: (pending: LoginReviewPending) => void
}) {
  const [method, setMethod] = useState<MfaMethod>(challenge.methods[0])
  const [code, setCode] = useState("")
  const [pending, setPending] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [sentTo, setSentTo] = useState<string | null>(null)
  const [cooldown, setCooldown] = useState(0)

  useEffect(() => {
    if (cooldown <= 0) return
    const id = window.setTimeout(() => setCooldown((c) => c - 1), 1000)
    return () => window.clearTimeout(id)
  }, [cooldown])

  function fail(e: unknown, fallback: string) {
    const review = reviewPendingOf(e)
    if (review && onReview) {
      onReview(review)
      return
    }
    const msg = e instanceof Error ? e.message : fallback
    if (e instanceof ApiError && TICKET_GONE.some((m) => msg.includes(m))) {
      onBack(msg)
      return
    }
    setError(msg)
    setCode("")
  }

  async function verify(body: { code?: string; assertion?: unknown }) {
    setPending(true)
    setError(null)
    try {
      onDone(
        await api.post<LoginResponse>("/login/mfa", {
          ticket: challenge.ticket,
          method,
          ...body,
        })
      )
    } catch (e) {
      fail(e, t("验证失败"))
    } finally {
      setPending(false)
    }
  }

  async function sendSms() {
    setPending(true)
    setError(null)
    try {
      const r = await api.post<{ phone: string }>("/login/mfa/sms", {
        ticket: challenge.ticket,
      })
      setSentTo(r.phone)
      setCooldown(60)
    } catch (e) {
      fail(e, t("发送失败"))
    } finally {
      setPending(false)
    }
  }

  async function verifyPasskey() {
    setPending(true)
    setError(null)
    try {
      const options = await api.post<{ publicKey: Record<string, unknown> }>("/login/mfa/webauthn", { ticket: challenge.ticket })
      const assertion = await getPasskey(options)
      onDone(
        await api.post<LoginResponse>("/login/mfa", {
          ticket: challenge.ticket,
          method: "webauthn",
          assertion,
        })
      )
    } catch (e) {
      if (e instanceof ApiError) fail(e, t("验证失败"))
      else setError(passkeyError(e, t("没有完成通行密钥验证")))
    } finally {
      setPending(false)
    }
  }

  function submit(e: FormEvent) {
    e.preventDefault()
    if (method === "webauthn") void verifyPasskey()
    else if (code) void verify({ code })
  }

  return (
    <form className="flex flex-col gap-5" onSubmit={submit}>
      {error && (
        <Alert variant="destructive">
          <AlertCircleIcon aria-hidden="true" />
          <AlertDescription>{error}</AlertDescription>
        </Alert>
      )}
      {challenge.methods.length > 1 && (
        <Tabs
          value={method}
          onValueChange={(v) => {
            setMethod(v as MfaMethod)
            setCode("")
            setError(null)
          }}
        >
          <TabsList className="w-full">
            {challenge.methods.map((m) => (
              <TabsTrigger key={m} value={m} data-testid={`mfa-method-${m}`}>
                {MFA_LABEL[m]()}
              </TabsTrigger>
            ))}
          </TabsList>
        </Tabs>
      )}

      {method === "totp" && <SixDigits value={code} onChange={setCode} onComplete={(v) => void verify({ code: v })} label={t("双因素验证码")} />}
      {method === "sms" && (
        <>
          <p className="text-muted-foreground text-center text-sm" role="status">
            {sentTo ? t("验证码已发送至 {phone}", { phone: sentTo }) : t("验证码将发送至 {phone}", { phone: challenge.phone ?? "" })}
          </p>
          <Button type="button" variant="outline" disabled={pending || cooldown > 0} onClick={() => void sendSms()} data-testid="mfa-send-sms">
            <MessageSquareIcon aria-hidden="true" />
            {cooldown > 0 ? t("{s} 秒后可重新发送", { s: cooldown }) : sentTo ? t("重新发送") : t("发送验证码")}
          </Button>
          {sentTo && <SixDigits value={code} onChange={setCode} onComplete={(v) => void verify({ code: v })} label={t("短信验证码")} />}
        </>
      )}
      {method === "radius" && (
        <Field>
          <FieldLabel htmlFor="mfa-radius-code">{t("动态口令")}</FieldLabel>
          <Input
            id="mfa-radius-code"
            data-testid="mfa-code"
            autoComplete="one-time-code"
            autoFocus
            maxLength={64}
            value={code}
            onChange={(e) => setCode(e.target.value)}
          />
        </Field>
      )}

      {method === "webauthn" ? (
        <Button type="submit" className="w-full" disabled={pending} data-testid="mfa-passkey">
          {pending ? <Spinner /> : <FingerprintIcon aria-hidden="true" />}
          {t("使用通行密钥验证")}
        </Button>
      ) : (
        (method !== "sms" || sentTo) && (
          <Button type="submit" className="w-full" disabled={pending || code === "" || (method !== "radius" && code.length < 6)} data-testid="mfa-submit">
            {pending && <Spinner />}
            {t("验证")}
          </Button>
        )
      )}
      <Button type="button" variant="link" className="text-muted-foreground" onClick={() => onBack()}>
        {t("返回重新输入账号")}
      </Button>
    </form>
  )
}
