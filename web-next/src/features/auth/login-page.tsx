// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { useCallback, useState, type FormEvent } from "react"
import { useQuery } from "@tanstack/react-query"
import { LanguageToggle } from "@/components/language-toggle"
import { Navigate, useLocation, useNavigate } from "react-router"
import { AlertCircleIcon, EyeIcon, EyeOffIcon, FingerprintIcon } from "lucide-react"

import { Alert, AlertDescription } from "@/components/reui/alert"
import { Frame, FrameDescription, FramePanel, FrameTitle } from "@/components/reui/frame"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { Field, FieldGroup, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { InputGroup, InputGroupAddon, InputGroupButton, InputGroupInput } from "@/components/ui/input-group"
import { Spinner } from "@/components/ui/spinner"
import { NoiseTexture } from "@/components/blocks/auth-4/components/noise-texture"
import { BrandMark } from "@/components/brand-mark"
import { ee } from "@/ee-registry"
import { brand } from "@/config/brand"
import { api, ApiError } from "@/lib/api"
import { useAuth } from "./auth-context"
import { reviewPendingOf } from "./login-review"
import { t } from "@/lib/i18n"
import { getPasskey, passkeyError, passkeySupported } from "@/lib/webauthn"
import { MfaStep } from "./mfa-step"
import type { LoginOptions, LoginResponse, LoginReviewPending, MfaChallenge } from "./types"

// 后端返回 code 100 表示账号密码正确、需要多因素认证（data 里是凭据和可选方式）
const NEED_MFA = 100

// 登录按钮的 disabled 要等下一次渲染才生效，连续点击或回车会在这之前再提交一次。
let loginBusy = false

function beginLogin(run: () => Promise<void>) {
  if (loginBusy) return
  loginBusy = true
  void run().finally(() => {
    loginBusy = false
  })
}

export function LoginPage() {
  const { user, login, acceptLogin } = useAuth()
  const navigate = useNavigate()
  const location = useLocation()
  // 只跳回站内路径（带查询参数，终端等页面靠它定位资产）
  const rawFrom = (location.state as { from?: string } | null)?.from
  const from = rawFrom?.startsWith("/") && !rawFrom.startsWith("//") ? rawFrom : "/"

  const [username, setUsername] = useState("")
  const [password, setPassword] = useState("")
  const [remember, setRemember] = useState(false)
  const [challenge, setChallenge] = useState<MfaChallenge | null>(null)
  const step = challenge ? "mfa" : "password"
  const [showPassword, setShowPassword] = useState(false)
  const [submitting, setSubmitting] = useState(false)
  const [error, setError] = useState<string | null>(null)
  // 登录审批（code 102）：账号密码、多因素认证或通行密钥都已通过，等待审批人处理
  const [review, setReview] = useState<LoginReviewPending | null>(null)
  const onReviewApproved = useCallback(() => navigate(from, { replace: true }), [navigate, from])
  const onReviewDone = useCallback((msg: string | null) => {
    setReview(null)
    setChallenge(null)
    setError(msg)
  }, [])
  const startReview = (pending: LoginReviewPending) => {
    setChallenge(null)
    setReview(pending)
  }
  // 是否可以用通行密钥免密登录（公开接口只返回开关和按钮文字）
  const options = useQuery({
    queryKey: ["login", "options"],
    queryFn: () => api.get<LoginOptions>("/login/options"),
    staleTime: 60_000,
    retry: false,
  })

  if (user) return <Navigate to={from} replace />

  function submit() {
    beginLogin(async () => {
      setSubmitting(true)
      setError(null)
      try {
        await login({ username, password, remember })
        navigate(from, { replace: true })
      } catch (e) {
        const data = e instanceof ApiError ? (e.data as MfaChallenge | undefined) : undefined
        const pending = reviewPendingOf(e)
        if (pending) startReview(pending)
        else if (e instanceof ApiError && e.code === NEED_MFA && data?.ticket) setChallenge(data)
        else setError(e instanceof Error ? e.message : t("登录失败"))
      } finally {
        setSubmitting(false)
      }
    })
  }

  function done(res: LoginResponse) {
    acceptLogin(res)
    navigate(from, { replace: true })
  }

  function passkeyLogin() {
    beginLogin(async () => {
      setSubmitting(true)
      setError(null)
      try {
        const begin = await api.post<{ key: string; options: { publicKey: Record<string, unknown> } }>("/login/passkey/begin")
        const credential = await getPasskey(begin.options)
        done(await api.post<LoginResponse>("/login/passkey/finish", { key: begin.key, remember, credential }))
      } catch (e) {
        const pending = reviewPendingOf(e)
        if (pending) startReview(pending)
        else setError(e instanceof ApiError ? e.message : passkeyError(e, t("没有完成通行密钥验证")))
      } finally {
        setSubmitting(false)
      }
    })
  }

  function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    submit()
  }

  return (
    <div className="bg-background relative min-h-svh w-full overflow-hidden">
      <div aria-hidden="true" className="pointer-events-none absolute inset-0 overflow-hidden">
        <NoiseTexture
          className="text-foreground/[0.015] dark:text-foreground/[0.03]"
          frequency={0.5}
          octaves={5}
          slope={0.08}
          noiseOpacity={0.28}
        />
      </div>

      <LanguageToggle className="absolute top-4 right-4 z-20" />
      <div className="relative z-10 flex min-h-svh items-center justify-center px-4 py-8 sm:px-6 sm:py-10">
        <div className="mx-auto flex w-full max-w-[28rem] flex-col gap-4">
          <Frame spacing="lg" className="w-full">
            <FramePanel className="flex flex-col gap-8 px-9 py-10 sm:px-11 sm:py-11">
              <div className="flex flex-col items-center gap-5 pt-3 text-center">
                <BrandMark className="size-9" />
                <div className="flex max-w-xs flex-col gap-1.5">
                  <FrameTitle className="text-2xl tracking-tight sm:text-[1.75rem]">
                    {review ? t("等待登录审批") : step === "password" ? t("登录 {name}", { name: brand.name }) : t("多因素认证")}
                  </FrameTitle>
                  <FrameDescription className="text-sm text-pretty">
                    {review ? username : step === "password" ? t(brand.tagline) : username}
                  </FrameDescription>
                </div>
              </div>

              {error && step === "password" && (
                <Alert variant="destructive">
                  <AlertCircleIcon aria-hidden="true" />
                  <AlertDescription>{error}</AlertDescription>
                </Alert>
              )}

              {review && ee.LoginReview ? (
                <ee.LoginReview pending={review} onApproved={onReviewApproved} onDone={onReviewDone} />
              ) : challenge ? (
                <MfaStep
                  challenge={challenge}
                  onDone={done}
                  onReview={startReview}
                  onBack={(msg) => {
                    setChallenge(null)
                    setError(msg ?? null)
                  }}
                />
              ) : (
                <form className="flex flex-col gap-5" onSubmit={handleSubmit}>
                  <FieldGroup className="gap-4">
                    <Field className="gap-2">
                      <FieldLabel htmlFor="login-username">{t("用户名")}</FieldLabel>
                      <Input
                        id="login-username"
                        autoComplete="username"
                        placeholder={t("请输入用户名")}
                        value={username}
                        onChange={(e) => setUsername(e.target.value)}
                        required
                        autoFocus
                      />
                    </Field>
                    {/* role=none：否则整组会被标成「密码」，显示/隐藏按钮也算进这个标签 */}
                    <Field className="gap-2" role="none">
                      <FieldLabel htmlFor="login-password">{t("密码")}</FieldLabel>
                      <InputGroup className="w-full">
                        <InputGroupInput
                          id="login-password"
                          type={showPassword ? "text" : "password"}
                          autoComplete="current-password"
                          placeholder={t("请输入密码")}
                          value={password}
                          onChange={(e) => setPassword(e.target.value)}
                          maxLength={100}
                          required
                        />
                        <InputGroupAddon align="inline-end">
                          <InputGroupButton
                            type="button"
                            size="icon-xs"
                            className="text-muted-foreground hover:text-foreground"
                            aria-label={showPassword ? t("隐藏密码") : t("显示密码")}
                            aria-pressed={showPassword}
                            onClick={() => setShowPassword((v) => !v)}
                          >
                            {showPassword ? (
                              <EyeOffIcon aria-hidden="true" className="size-4" />
                            ) : (
                              <EyeIcon aria-hidden="true" className="size-4" />
                            )}
                          </InputGroupButton>
                        </InputGroupAddon>
                      </InputGroup>
                    </Field>
                    <Field orientation="horizontal" className="gap-2">
                      <Checkbox
                        id="login-remember"
                        checked={remember}
                        onCheckedChange={(v) => setRemember(v === true)}
                      />
                      <FieldLabel htmlFor="login-remember" className="font-normal">
                        {t("两周内保持登录")}
                      </FieldLabel>
                    </Field>
                  </FieldGroup>

                  <Button
                    type="submit"
                    className="w-full"
                    disabled={submitting}
                  >
                    {submitting && <Spinner />}
                    {t("登录")}
                  </Button>
                  {ee.SsoButtons && <ee.SsoButtons remember={remember} />}
                  {options.data?.passkey && passkeySupported() && (
                    <Button type="button" variant="outline" className="w-full" disabled={submitting} data-testid="passkey-login" onClick={passkeyLogin}>
                      <FingerprintIcon aria-hidden="true" />
                      {t("使用通行密钥登录")}
                    </Button>
                  )}
                </form>
              )}
            </FramePanel>
          </Frame>
        </div>
      </div>
    </div>
  )
}
