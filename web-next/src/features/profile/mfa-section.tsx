// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { useEffect, useState } from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { FingerprintIcon, MessageSquareIcon, PlusIcon, Trash2Icon } from "lucide-react"
import { toast } from "sonner"

import { Badge } from "@/components/reui/badge"
import { Button } from "@/components/ui/button"
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { Field, FieldGroup, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { InputOTP, InputOTPGroup, InputOTPSlot } from "@/components/ui/input-otp"
import { Spinner } from "@/components/ui/spinner"
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { MFA_LABEL } from "@/features/auth/mfa-step"
import type { MfaMethod } from "@/features/auth/types"
import { api } from "@/lib/api"
import { t } from "@/lib/i18n"
import { createPasskey, getPasskey, passkeyError, passkeySupported } from "@/lib/webauthn"

const errMsg = (e: unknown, fallback: string) => (e instanceof Error ? e.message : fallback)

export type MfaStatus = {
  required: boolean
  enforced: boolean
  needsSetup: boolean
  methods: MfaMethod[] | null
  idpManaged: boolean
  phone: string
  smsAvailable: boolean
  radiusAvailable: boolean
  webauthnEnabled: boolean
  passkeys: { id: string; name: string; created: number; lastUsed: number }[] | null
}

// 放在账号信息的键下：开启 / 关闭任何验证方式后刷新账号信息时一并刷新
export const MFA_STATUS_KEY = ["account", "info", "mfa"]

export function useMfaStatus() {
  return useQuery({
    queryKey: MFA_STATUS_KEY,
    queryFn: () => api.get<MfaStatus>("/account/mfa"),
  })
}

/** 修改验证方式时要通过的第二因素：已有可用方式时为这些方式，首次登记为空（只验证密码） */
function ownerMethods(status: MfaStatus): MfaMethod[] {
  return status.required ? (status.methods ?? []) : []
}

function useRefreshMfa() {
  const queryClient = useQueryClient()
  return () => void queryClient.invalidateQueries({ queryKey: ["account", "info"] })
}

function SixDigits({ id, value, onChange, label }: { id?: string; value: string; onChange: (v: string) => void; label: string }) {
  return (
    <InputOTP id={id} maxLength={6} value={value} onChange={onChange} aria-label={label} data-testid="mfa-code">
      <InputOTPGroup>
        {Array.from({ length: 6 }, (_, i) => (
          <InputOTPSlot key={i} index={i} />
        ))}
      </InputOTPGroup>
    </InputOTP>
  )
}

function useCooldown() {
  const [left, setLeft] = useState(0)
  useEffect(() => {
    if (left <= 0) return
    const id = window.setTimeout(() => setLeft((c) => c - 1), 1000)
    return () => window.clearTimeout(id)
  }, [left])
  return [left, () => setLeft(60)] as const
}

// ── 手机号 ──

function PhoneDialog({ methods, onOpenChange }: { methods: MfaMethod[]; onOpenChange: (o: boolean) => void }) {
  const refresh = useRefreshMfa()
  const stepUp = useStepUp(methods)
  const [phone, setPhone] = useState("")
  const [password, setPassword] = useState("")
  const [code, setCode] = useState("")
  const [sent, setSent] = useState(false)
  const [cooldown, startCooldown] = useCooldown()
  const send = useMutation({
    mutationFn: async () => api.post<null>("/account/phone/code", { phone, password, mfa: await stepUp.resolve() }),
    onSuccess: () => {
      setSent(true)
      startCooldown()
    },
    onError: (e) => toast.error(errMsg(e, t("发送失败"))),
  })
  const save = useMutation({
    mutationFn: () => api.post<null>("/account/phone", { phone, code }),
    onSuccess: () => {
      toast.success(t("手机号已更新"))
      refresh()
      onOpenChange(false)
    },
    onError: (e) => {
      setCode("")
      toast.error(errMsg(e, t("验证失败")))
    },
  })
  return (
    <Dialog open onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-sm">
        <DialogHeader>
          <DialogTitle>{t("设置手机号")}</DialogTitle>
          <DialogDescription>{t("验证码会发送到新号码，用于登录时接收短信验证码。")}</DialogDescription>
        </DialogHeader>
        <form
          className="flex flex-col gap-4"
          onSubmit={(e) => {
            e.preventDefault()
            if (sent && code.length === 6) save.mutate()
            else if (phone && password && stepUp.ready) send.mutate()
          }}
        >
          <FieldGroup className="gap-4">
            <Field>
              <FieldLabel htmlFor="phone-number">{t("手机号")}</FieldLabel>
              <Input id="phone-number" type="tel" autoComplete="tel" autoFocus value={phone} onChange={(e) => setPhone(e.target.value)} />
            </Field>
            <Field>
              <FieldLabel htmlFor="phone-password">{t("登录密码")}</FieldLabel>
              <Input id="phone-password" type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} />
            </Field>
            {!sent && stepUp.fields}
            <Button
              type="button"
              variant="outline"
              disabled={!phone || !password || (!sent && !stepUp.ready) || send.isPending || cooldown > 0}
              onClick={() => send.mutate()}
              data-testid="phone-send-code"
            >
              {send.isPending ? <Spinner /> : <MessageSquareIcon aria-hidden="true" />}
              {cooldown > 0 ? t("{s} 秒后可重新发送", { s: cooldown }) : sent ? t("重新发送") : t("发送验证码")}
            </Button>
            {sent && (
              <Field>
                <FieldLabel>{t("短信验证码")}</FieldLabel>
                <SixDigits value={code} onChange={setCode} label={t("短信验证码")} />
              </Field>
            )}
          </FieldGroup>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
              {t("取消")}
            </Button>
            <Button type="submit" disabled={!sent || code.length < 6 || save.isPending} data-testid="phone-save">
              {save.isPending && <Spinner />}
              {t("保存")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

/** 修改验证方式前核对身份：登录密码，已有可用方式时加第二因素（清除手机号、删除通行密钥、登记通行密钥） */
function PasswordDialog({
  methods,
  title,
  description,
  confirmText,
  destructive,
  withName,
  pending,
  onSubmit,
  onOpenChange,
}: {
  methods: MfaMethod[]
  title: string
  description: string
  confirmText: string
  destructive?: boolean
  withName?: boolean
  pending: boolean
  onSubmit: (password: string, name: string, mfa: MfaProof | undefined) => void
  onOpenChange: (o: boolean) => void
}) {
  const [password, setPassword] = useState("")
  const [name, setName] = useState("")
  const [resolving, setResolving] = useState(false)
  const stepUp = useStepUp(methods)
  async function submit() {
    setResolving(true)
    try {
      onSubmit(password, name, await stepUp.resolve())
    } catch (e) {
      toast.error(errMsg(e, t("验证失败")))
    } finally {
      setResolving(false)
    }
  }
  return (
    <Dialog open onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-sm">
        <form
          className="contents"
          onSubmit={(e) => {
            e.preventDefault()
            if (password && stepUp.ready) void submit()
          }}
        >
          <DialogHeader>
            <DialogTitle>{title}</DialogTitle>
            <DialogDescription>{description}</DialogDescription>
          </DialogHeader>
          <FieldGroup className="gap-4">
            {withName && (
              <Field>
                <FieldLabel htmlFor="passkey-name">{t("名称")}</FieldLabel>
                <Input id="passkey-name" maxLength={100} placeholder={t("例如：办公电脑")} value={name} onChange={(e) => setName(e.target.value)} />
              </Field>
            )}
            <Field>
              <FieldLabel htmlFor="mfa-password">{t("登录密码")}</FieldLabel>
              <Input
                id="mfa-password"
                type="password"
                autoComplete="current-password"
                autoFocus
                value={password}
                onChange={(e) => setPassword(e.target.value)}
              />
            </Field>
            {stepUp.fields}
          </FieldGroup>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
              {t("取消")}
            </Button>
            <Button
              type="submit"
              variant={destructive ? "destructive" : "default"}
              disabled={!password || !stepUp.ready || pending || resolving}
              data-testid="password-confirm"
            >
              {(pending || resolving) && <Spinner />}
              {confirmText}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

export function PhoneSection({ status }: { status: MfaStatus }) {
  const refresh = useRefreshMfa()
  const [dialog, setDialog] = useState<"set" | "clear" | null>(null)
  const clear = useMutation({
    mutationFn: ({ password, mfa }: { password: string; mfa?: MfaProof }) => api.post<null>("/account/phone", { phone: "", password, mfa }),
    onSuccess: () => {
      toast.success(t("手机号已清除"))
      refresh()
      setDialog(null)
    },
    onError: (e) => toast.error(errMsg(e, t("操作失败"))),
  })
  return (
    <div className="flex flex-col items-start gap-3">
      {status.phone ? (
        <span className="font-mono text-sm" data-testid="phone-masked">
          {status.phone}
        </span>
      ) : (
        <Badge variant="warning-light">{t("未设置")}</Badge>
      )}
      <div className="flex gap-2">
        {status.smsAvailable && (
          <Button variant={status.phone ? "outline" : "default"} onClick={() => setDialog("set")} data-testid="phone-set">
            {status.phone ? t("更换") : t("设置")}
          </Button>
        )}
        {status.phone && (
          <Button variant="outline" onClick={() => setDialog("clear")}>
            {t("清除")}
          </Button>
        )}
      </div>
      {dialog === "set" && <PhoneDialog methods={ownerMethods(status)} onOpenChange={(o) => !o && setDialog(null)} />}
      {dialog === "clear" && (
        <PasswordDialog
          methods={ownerMethods(status)}
          title={t("清除手机号")}
          description={t("清除后不能再用短信验证码登录。")}
          confirmText={t("清除")}
          destructive
          pending={clear.isPending}
          onSubmit={(password, _name, mfa) => clear.mutate({ password, mfa })}
          onOpenChange={(o) => !o && setDialog(null)}
        />
      )}
    </div>
  )
}

// ── 通行密钥 ──

export function PasskeySection({ status }: { status: MfaStatus }) {
  const refresh = useRefreshMfa()
  const [adding, setAdding] = useState(false)
  const [removing, setRemoving] = useState<string | null>(null)
  const add = useMutation({
    mutationFn: async ({ password, name, mfa }: { password: string; name: string; mfa?: MfaProof }) => {
      const begin = await api.post<{
        key: string
        options: { publicKey: Record<string, unknown> }
      }>("/account/webauthn/register/begin", { password, mfa })
      let credential: Record<string, unknown>
      try {
        credential = await createPasskey(begin.options)
      } catch (e) {
        throw new Error(passkeyError(e, t("没有完成通行密钥登记")))
      }
      return api.post<null>("/account/webauthn/register/finish", {
        key: begin.key,
        name,
        credential,
      })
    },
    onSuccess: () => {
      toast.success(t("通行密钥已添加"))
      refresh()
      setAdding(false)
    },
    onError: (e) => toast.error(errMsg(e, t("添加失败"))),
  })
  const remove = useMutation({
    mutationFn: ({ id, password, mfa }: { id: string; password: string; mfa?: MfaProof }) =>
      api.post<null>(`/account/webauthn/${id}/delete`, { password, mfa }),
    onSuccess: () => {
      toast.success(t("通行密钥已删除"))
      refresh()
      setRemoving(null)
    },
    onError: (e) => toast.error(errMsg(e, t("删除失败"))),
  })
  const passkeys = status.passkeys ?? []
  return (
    <div className="flex max-w-xl flex-col items-start gap-3">
      {passkeys.length > 0 && (
        <ul className="w-full divide-y rounded-md border text-sm" aria-label={t("通行密钥")}>
          {passkeys.map((k) => (
            <li key={k.id} className="flex items-center gap-3 px-3 py-2" data-testid="passkey-item">
              <FingerprintIcon aria-hidden="true" className="text-muted-foreground size-4" />
              <div className="flex min-w-0 flex-1 flex-col">
                <span className="truncate">{k.name}</span>
                <span className="text-muted-foreground text-xs">
                  {k.lastUsed
                    ? t("最近使用 {time}", {
                        time: new Date(k.lastUsed).toLocaleString(),
                      })
                    : t("添加于 {time}", {
                        time: new Date(k.created).toLocaleString(),
                      })}
                </span>
              </div>
              <Button size="icon" variant="ghost" aria-label={t("删除 {name}", { name: k.name })} onClick={() => setRemoving(k.id)}>
                <Trash2Icon aria-hidden="true" />
              </Button>
            </li>
          ))}
        </ul>
      )}
      {status.webauthnEnabled &&
        (passkeySupported() ? (
          <Button variant={passkeys.length ? "outline" : "default"} onClick={() => setAdding(true)} data-testid="passkey-add">
            <PlusIcon aria-hidden="true" />
            {t("添加通行密钥")}
          </Button>
        ) : (
          <p className="text-muted-foreground text-sm">{t("当前浏览器不支持通行密钥")}</p>
        ))}
      {adding && (
        <PasswordDialog
          methods={ownerMethods(status)}
          title={t("添加通行密钥")}
          description={t("验证密码后，按浏览器提示使用安全密钥、指纹或面容。")}
          confirmText={t("继续")}
          withName
          pending={add.isPending}
          onSubmit={(password, name, mfa) => add.mutate({ password, name, mfa })}
          onOpenChange={setAdding}
        />
      )}
      {removing && (
        <PasswordDialog
          methods={ownerMethods(status)}
          title={t("删除通行密钥")}
          description={t("删除后不能再用这把密钥登录。")}
          confirmText={t("删除")}
          destructive
          pending={remove.isPending}
          onSubmit={(password, _name, mfa) => remove.mutate({ id: removing, password, mfa })}
          onOpenChange={(o) => !o && setRemoving(null)}
        />
      )}
    </div>
  )
}

// ── 敏感操作前的第二因素（生成 API 令牌） ──

export type MfaProof = {
  method: MfaMethod
  code?: string
  assertion?: unknown
}

/** 选择验证方式并填写验证码；通行密钥在提交时由 resolve 调起浏览器验证 */
export function useStepUp(methods: MfaMethod[]) {
  const [method, setMethod] = useState<MfaMethod | undefined>(methods[0])
  const [code, setCode] = useState("")
  const [sentTo, setSentTo] = useState<string | null>(null)
  const [cooldown, startCooldown] = useCooldown()
  const [sending, setSending] = useState(false)
  const current = method && methods.includes(method) ? method : methods[0]
  const ready = !current || current === "webauthn" || (current === "radius" ? code !== "" : code.length === 6)

  async function sendSms() {
    setSending(true)
    try {
      const r = await api.post<{ phone: string }>("/account/mfa/sms")
      setSentTo(r.phone)
      startCooldown()
    } catch (e) {
      toast.error(errMsg(e, t("发送失败")))
    } finally {
      setSending(false)
    }
  }

  async function resolve(): Promise<MfaProof | undefined> {
    if (!current) return undefined
    if (current !== "webauthn") return { method: current, code }
    const options = await api.post<{ publicKey: Record<string, unknown> }>("/account/mfa/webauthn")
    try {
      return { method: current, assertion: await getPasskey(options) }
    } catch (e) {
      throw new Error(passkeyError(e, t("没有完成通行密钥验证")))
    }
  }

  const fields = current ? (
    <Field>
      <FieldLabel>{t("多因素认证")}</FieldLabel>
      {methods.length > 1 && (
        <Tabs
          value={current}
          onValueChange={(v) => {
            setMethod(v as MfaMethod)
            setCode("")
          }}
        >
          <TabsList className="w-full">
            {methods.map((m) => (
              <TabsTrigger key={m} value={m} data-testid={`mfa-method-${m}`}>
                {MFA_LABEL[m]()}
              </TabsTrigger>
            ))}
          </TabsList>
        </Tabs>
      )}
      {current === "totp" && <SixDigits value={code} onChange={setCode} label={t("双因素验证码")} />}
      {current === "sms" && (
        <div className="flex flex-col gap-2">
          <Button type="button" variant="outline" disabled={sending || cooldown > 0} onClick={() => void sendSms()} data-testid="mfa-send-sms">
            <MessageSquareIcon aria-hidden="true" />
            {cooldown > 0 ? t("{s} 秒后可重新发送", { s: cooldown }) : sentTo ? t("重新发送") : t("发送验证码")}
          </Button>
          {sentTo && <SixDigits value={code} onChange={setCode} label={t("短信验证码")} />}
        </div>
      )}
      {current === "radius" && (
        <Input
          aria-label={t("动态口令")}
          data-testid="mfa-code"
          autoComplete="one-time-code"
          maxLength={64}
          value={code}
          onChange={(e) => setCode(e.target.value)}
        />
      )}
      {current === "webauthn" && <p className="text-muted-foreground text-sm">{t("提交后按浏览器提示使用通行密钥。")}</p>}
    </Field>
  ) : null

  return { fields, ready, resolve }
}
