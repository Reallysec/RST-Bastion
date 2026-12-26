// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { useState, type ReactNode } from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { CopyIcon, KeyRoundIcon, RefreshCwIcon, ShieldCheckIcon, ShieldOffIcon, Trash2Icon } from "lucide-react"
import { toast } from "sonner"

import { ConfirmDialog } from "@/components/confirm-dialog"
import { PageHeader } from "@/components/page-header"
import { Badge } from "@/components/reui/badge"
import { Frame, FramePanel } from "@/components/reui/frame"
import { Button } from "@/components/ui/button"
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { Field, FieldDescription, FieldError, FieldGroup, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { InputOTP, InputOTPGroup, InputOTPSlot } from "@/components/ui/input-otp"
import { Spinner } from "@/components/ui/spinner"
import { useAuth } from "@/features/auth/auth-context"
import { PublicKeysSection } from "@/features/profile/public-keys-section"
import { isExternalSource, isIdpSource, type MfaMethod } from "@/features/auth/types"
import { PasskeySection, PhoneSection, useMfaStatus, useStepUp, type MfaProof } from "./mfa-section"
import { api } from "@/lib/api"
import { passwordHint, passwordProblem } from "@/lib/password-policy"
import { t } from "@/lib/i18n"

const errMsg = (e: unknown, fallback: string) => (e instanceof Error ? e.message : fallback)

function Section({ title, description, children }: { title: string; description: string; children: ReactNode }) {
  return (
    <section className="grid gap-4 py-6 first:pt-0 last:pb-0 md:grid-cols-[16rem_1fr] md:gap-10">
      <div className="flex flex-col gap-1">
        <h2 className="text-sm font-semibold">{title}</h2>
        <p className="text-muted-foreground text-sm">{description}</p>
      </div>
      <div className="min-w-0">{children}</div>
    </section>
  )
}

// ── 修改密码 ──

export function ChangePasswordForm() {
  const { user, logout } = useAuth()
  const [oldPassword, setOld] = useState("")
  const [newPassword, setNew] = useState("")
  const [confirm, setConfirm] = useState("")
  const mismatch = confirm !== "" && confirm !== newPassword
  const problem = newPassword !== "" ? passwordProblem(newPassword, user?.passwordPolicy) : ""
  const tooShort = problem !== ""
  const save = useMutation({
    mutationFn: () => api.post<null>("/account/change-password", { oldPassword, newPassword }),
    // 后端已让该用户的所有登录失效：立即回到登录页，而不是等下一次请求 401
    onSuccess: () => {
      toast.success(t("密码已修改，请重新登录"))
      void logout()
    },
    onError: (e) => toast.error(errMsg(e, t("修改失败"))),
  })
  return (
    <form
      className="max-w-sm"
      onSubmit={(e) => {
        e.preventDefault()
        if (!oldPassword || !newPassword || mismatch || tooShort) return
        save.mutate()
      }}
    >
      <FieldGroup className="gap-4">
        <Field>
          <FieldLabel htmlFor="pw-old">{t("当前密码")}</FieldLabel>
          <Input id="pw-old" type="password" autoComplete="current-password" value={oldPassword} onChange={(e) => setOld(e.target.value)} />
        </Field>
        <Field data-invalid={tooShort}>
          <FieldLabel htmlFor="pw-new">{t("新密码")}</FieldLabel>
          <Input id="pw-new" type="password" autoComplete="new-password" value={newPassword} onChange={(e) => setNew(e.target.value)} aria-invalid={tooShort} />
          {tooShort ? (
            <FieldError>{problem}</FieldError>
          ) : (
            <FieldDescription>{t("{hint}。修改后所有设备上的登录都会失效。", { hint: passwordHint(user?.passwordPolicy) })}</FieldDescription>
          )}
        </Field>
        <Field data-invalid={mismatch}>
          <FieldLabel htmlFor="pw-confirm">{t("确认新密码")}</FieldLabel>
          <Input id="pw-confirm" type="password" autoComplete="new-password" value={confirm} onChange={(e) => setConfirm(e.target.value)} aria-invalid={mismatch} />
          {mismatch && <FieldError>{t("两次输入不一致")}</FieldError>}
        </Field>
        <div>
          <Button type="submit" disabled={save.isPending || !oldPassword || !newPassword || mismatch || tooShort}>
            {save.isPending && <Spinner />}
            {t("修改密码")}
          </Button>
        </div>
      </FieldGroup>
    </form>
  )
}

// ── 双因素认证 ──

function BindTotpDialog({ rebind, onOpenChange }: { rebind: boolean; onOpenChange: (o: boolean) => void }) {
  const queryClient = useQueryClient()
  const [code, setCode] = useState("")
  const [password, setPassword] = useState("")
  const secret = useQuery({
    queryKey: ["totp-secret"],
    queryFn: () => api.get<{ qr: string; secret: string }>("/account/reload-totp"),
    gcTime: 0,
    staleTime: Infinity,
  })
  const confirm = useMutation({
    mutationFn: () => api.post<null>("/account/confirm-totp", { secret: secret.data?.secret, totp: code, password }),
    onSuccess: () => {
      toast.success(t("双因素认证已开启"))
      void queryClient.invalidateQueries({ queryKey: ["account", "info"] })
      onOpenChange(false)
    },
    onError: (e) => {
      setCode("")
      toast.error(errMsg(e, t("验证失败")))
    },
  })
  const ready = code.length === 6 && password !== ""

  return (
    <Dialog open onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-sm">
        <DialogHeader>
          <DialogTitle>{rebind ? t("重新绑定双因素认证") : t("开启双因素认证")}</DialogTitle>
          <DialogDescription>{t("用验证器 App（如 Google Authenticator、Microsoft Authenticator）扫码，再输入 6 位验证码。")}</DialogDescription>
        </DialogHeader>
        <form
          className="flex flex-col items-center gap-4"
          onSubmit={(e) => {
            e.preventDefault()
            if (ready) confirm.mutate()
          }}
        >
          {secret.isLoading ? (
            <div className="flex size-[200px] items-center justify-center">
              <Spinner />
            </div>
          ) : secret.data ? (
            <>
              <img src={`data:image/png;base64,${secret.data.qr}`} alt={t("双因素认证二维码")} width={200} height={200} className="rounded-md bg-white p-2" />
              <details className="text-muted-foreground w-full text-xs">
                <summary className="cursor-pointer">{t("无法扫码？手动输入密钥")}</summary>
                <code className="bg-muted mt-1 block rounded px-2 py-1 font-mono break-all select-all">{secret.data.secret}</code>
              </details>
            </>
          ) : (
            <p className="text-destructive text-sm">{errMsg(secret.error, t("获取二维码失败"))}</p>
          )}
          <Field className="w-full">
            <FieldLabel htmlFor="totp-password">{t("登录密码")}</FieldLabel>
            <Input id="totp-password" type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} />
            <FieldDescription>{rebind ? t("已开启双因素认证，重新绑定需要验证密码。") : t("开启双因素认证需要验证密码。")}</FieldDescription>
          </Field>
          <InputOTP maxLength={6} value={code} onChange={setCode} aria-label={t("6 位验证码")}>
            <InputOTPGroup>
              {Array.from({ length: 6 }, (_, i) => (
                <InputOTPSlot key={i} index={i} />
              ))}
            </InputOTPGroup>
          </InputOTP>
          <DialogFooter className="w-full">
            <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
              {t("取消")}
            </Button>
            <Button type="submit" disabled={!ready || confirm.isPending || !secret.data}>
              {confirm.isPending && <Spinner />}
              {t("确认绑定")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

function DisableTotpDialog({ onOpenChange }: { onOpenChange: (o: boolean) => void }) {
  const queryClient = useQueryClient()
  const [password, setPassword] = useState("")
  const disable = useMutation({
    mutationFn: () => api.post<string>("/account/reset-totp", { password }),
    onSuccess: () => {
      toast.success(t("双因素认证已关闭"))
      void queryClient.invalidateQueries({ queryKey: ["account", "info"] })
      onOpenChange(false)
    },
    onError: (e) => toast.error(errMsg(e, t("操作失败"))),
  })
  return (
    <Dialog open onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-sm">
        <form
          className="contents"
          onSubmit={(e) => {
            e.preventDefault()
            if (password) disable.mutate()
          }}
        >
          <DialogHeader>
            <DialogTitle>{t("关闭双因素认证")}</DialogTitle>
            <DialogDescription>{t("关闭后只用密码即可登录，账号安全性会降低。")}</DialogDescription>
          </DialogHeader>
          <Field>
            <FieldLabel htmlFor="totp-off-password">{t("登录密码")}</FieldLabel>
            <Input id="totp-off-password" type="password" autoComplete="current-password" autoFocus value={password} onChange={(e) => setPassword(e.target.value)} />
          </Field>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
              {t("取消")}
            </Button>
            <Button type="submit" variant="destructive" disabled={!password || disable.isPending}>
              {disable.isPending && <Spinner />}
              {t("关闭")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

export function TotpSection({ enabled }: { enabled: boolean }) {
  const [dialog, setDialog] = useState<"bind" | "disable" | null>(null)
  return (
    <div className="flex flex-col items-start gap-3">
      {enabled ? (
        <Badge variant="success-light">
          <ShieldCheckIcon aria-hidden="true" />
          {t("已开启")}
        </Badge>
      ) : (
        <Badge variant="warning-light">
          <ShieldOffIcon aria-hidden="true" />
          {t("未开启")}
        </Badge>
      )}
      <div className="flex gap-2">
        <Button variant={enabled ? "outline" : "default"} onClick={() => setDialog("bind")}>
          {enabled ? t("重新绑定") : t("开启")}
        </Button>
        {enabled && (
          <Button variant="outline" onClick={() => setDialog("disable")}>
            {t("关闭")}
          </Button>
        )}
      </div>
      {dialog === "bind" && <BindTotpDialog rebind={enabled} onOpenChange={(o) => !o && setDialog(null)} />}
      {dialog === "disable" && <DisableTotpDialog onOpenChange={(o) => !o && setDialog(null)} />}
    </div>
  )
}

// ── API 令牌 ──

/** 生成 API 令牌前验证身份：登录密码，需要多因素认证时还要第二因素 */
function GenTokenDialog({ methods, pending, onSubmit, onOpenChange }: { methods: MfaMethod[]; pending: boolean; onSubmit: (password: string, mfa?: MfaProof) => void; onOpenChange: (o: boolean) => void }) {
  const [password, setPassword] = useState("")
  const stepUp = useStepUp(methods)
  const [resolving, setResolving] = useState(false)
  const ready = password !== "" && stepUp.ready
  async function submit() {
    setResolving(true)
    try {
      onSubmit(password, await stepUp.resolve())
    } catch (e) {
      toast.error(errMsg(e, t("验证失败")))
    } finally {
      setResolving(false)
    }
  }
  return (
    <Dialog open onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-sm">
        <DialogHeader>
          <DialogTitle>{t("生成 API 令牌")}</DialogTitle>
          <DialogDescription>{t("API 令牌长期有效、权限与你的账号相同，生成前需要验证身份。旧令牌会立即失效。")}</DialogDescription>
        </DialogHeader>
        <form
          className="flex flex-col gap-4"
          onSubmit={(e) => {
            e.preventDefault()
            if (ready) void submit()
          }}
        >
          <Field>
            <FieldLabel htmlFor="token-password">{t("登录密码")}</FieldLabel>
            <Input id="token-password" type="password" autoComplete="current-password" autoFocus value={password} onChange={(e) => setPassword(e.target.value)} />
          </Field>
          {stepUp.fields}
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
              {t("取消")}
            </Button>
            <Button type="submit" disabled={!ready || pending || resolving}>
              {(pending || resolving) && <Spinner />}
              {t("生成")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

function AccessTokenSection({ methods }: { methods: MfaMethod[] }) {
  const [verifying, setVerifying] = useState(false)
  const queryClient = useQueryClient()
  const [confirmDelete, setConfirmDelete] = useState(false)
  // 服务端只保存令牌摘要：明文只在生成后显示这一次
  const [fresh, setFresh] = useState<string | null>(null)
  const token = useQuery({
    queryKey: ["account", "access-token"],
    queryFn: () => api.get<{ exists: boolean; created: string }>("/account/access-token"),
  })
  const refresh = () => void queryClient.invalidateQueries({ queryKey: ["account", "access-token"] })
  const gen = useMutation({
    mutationFn: (v: { password: string; mfa?: MfaProof }) => api.post<{ token: string }>("/account/access-token", v),
    onSuccess: (data) => {
      setVerifying(false)
      setFresh(data.token)
      toast.success(t("已生成新令牌，旧令牌立即失效"))
      refresh()
    },
    onError: (e) => toast.error(errMsg(e, t("生成失败"))),
  })
  const del = useMutation({
    mutationFn: () => api.del<null>("/account/access-token"),
    onSuccess: () => {
      toast.success(t("令牌已删除"))
      setConfirmDelete(false)
      setFresh(null)
      refresh()
    },
    onError: (e) => toast.error(errMsg(e, t("删除失败"))),
  })
  const exists = token.data?.exists ?? false
  return (
    <div className="flex max-w-xl flex-col gap-3">
      {token.isLoading ? (
        <Spinner />
      ) : fresh ? (
        <>
          <div className="flex gap-2">
            <Input readOnly value={fresh} className="font-mono text-xs" aria-label={t("API 令牌")} onFocus={(e) => e.currentTarget.select()} />
            <Button
              size="icon"
              variant="outline"
              aria-label={t("复制令牌")}
              onClick={() => void navigator.clipboard?.writeText(fresh).then(() => toast.success(t("已复制")))}
            >
              <CopyIcon aria-hidden="true" />
            </Button>
          </div>
          <p className="text-muted-foreground text-xs">{t("令牌只显示这一次，请立即复制保存。请求时放在请求头 X-Auth-Token 中，权限与你的账号相同。")}</p>
        </>
      ) : exists ? (
        <p className="text-muted-foreground text-sm">{t("已有 API 令牌，生成于 {created}。令牌不再显示，遗失时请重新生成。", { created: token.data?.created ?? "" })}</p>
      ) : (
        <p className="text-muted-foreground text-sm">{t("还没有 API 令牌。")}</p>
      )}
      <div className="flex gap-2">
        <Button variant="outline" disabled={gen.isPending} onClick={() => setVerifying(true)}>
          {gen.isPending ? <Spinner /> : exists ? <RefreshCwIcon aria-hidden="true" /> : <KeyRoundIcon aria-hidden="true" />}
          {exists ? t("重新生成") : t("生成令牌")}
        </Button>
        {exists && (
          <Button variant="outline" onClick={() => setConfirmDelete(true)}>
            <Trash2Icon aria-hidden="true" />
            {t("删除")}
          </Button>
        )}
      </div>
      {verifying && <GenTokenDialog methods={methods} pending={gen.isPending} onSubmit={(password, mfa) => gen.mutate({ password, mfa })} onOpenChange={setVerifying} />}
      <ConfirmDialog
        open={confirmDelete}
        onOpenChange={setConfirmDelete}
        title={t("删除 API 令牌")}
        description={t("删除后使用该令牌的脚本和集成将无法访问。")}
        confirmText={t("删除")}
        pending={del.isPending}
        onConfirm={() => del.mutate()}
      />
    </div>
  )
}

export function ProfilePage() {
  const { user } = useAuth()
  const mfa = useMfaStatus()
  if (!user) return null
  const external = isExternalSource(user.source)
  return (
    <div className="flex flex-col gap-6">
      <PageHeader title={t("个人中心")} description={t("账号信息与登录安全")} />
      <Frame>
        <FramePanel className="divide-y">
          <Section title={t("账号")} description={t("账号与类型由管理员维护。")}>
            <dl className="grid max-w-sm grid-cols-[5rem_1fr] gap-y-2 text-sm">
              <dt className="text-muted-foreground">{t("登录账号")}</dt>
              <dd className="font-mono">{user.username}</dd>
              <dt className="text-muted-foreground">{t("昵称")}</dt>
              <dd>{user.nickname}</dd>
              <dt className="text-muted-foreground">{t("类型")}</dt>
              <dd>{user.type === "admin" ? t("管理员") : t("普通用户")}</dd>
            </dl>
          </Section>
          {external ? (
            <Section title={t("密码")} description="">
              <p className="text-muted-foreground text-sm">
                {user.source === "ldap" ? t("密码由 LDAP 目录管理，请在目录中修改。") : t("通过单点登录认证，密码与多因素认证由身份提供方管理。")}
              </p>
            </Section>
          ) : (
            <Section title={t("修改密码")} description={t("建议定期更换，且不要与其他网站共用。")}>
              <ChangePasswordForm />
            </Section>
          )}
          {/* 单点登录账号没有登录密码，双因素与 API 令牌都需要验证密码 */}
          {!isIdpSource(user.source) && (
            <>
              <Section title={t("双因素认证")} description={t("登录时除密码外还需输入验证器 App 上的动态码。")}>
                <TotpSection enabled={user.enableTotp} />
              </Section>
              {mfa.data && (mfa.data.webauthnEnabled || (mfa.data.passkeys?.length ?? 0) > 0) && (
                <Section title={t("通行密钥")} description={t("用安全密钥、指纹或面容代替验证码。")}>
                  <PasskeySection status={mfa.data} />
                </Section>
              )}
              {mfa.data && (mfa.data.smsAvailable || mfa.data.phone) && (
                <Section title={t("手机号")} description={t("用于接收短信验证码。")}>
                  <PhoneSection status={mfa.data} />
                </Section>
              )}
              <Section title={t("API 令牌")} description={t("用于脚本或第三方系统调用接口，请像密码一样保管。")}>
                <AccessTokenSection methods={mfa.data?.required ? (mfa.data.methods ?? []) : []} />
              </Section>
            </>
          )}
          <Section title={t("SSH 公钥")} description={t("用于以公钥登录内置 SSH 服务。")}>
            <PublicKeysSection reauth={{ password: !isIdpSource(user.source), methods: mfa.data?.required ? (mfa.data.methods ?? []) : [] }} />
          </Section>
        </FramePanel>
      </Frame>
    </div>
  )
}
