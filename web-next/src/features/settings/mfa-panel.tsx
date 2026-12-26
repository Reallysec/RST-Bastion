// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { useQuery } from "@tanstack/react-query"
import { CopyIcon } from "lucide-react"
import { toast } from "sonner"

import { useState } from "react"

import { MultiSelect } from "@/components/multi-select"
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog"
import { Button } from "@/components/ui/button"
import { Field, FieldDescription, FieldGroup, FieldLabel } from "@/components/ui/field"
import { InputGroup, InputGroupAddon, InputGroupButton, InputGroupInput } from "@/components/ui/input-group"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Separator } from "@/components/ui/separator"
import { Spinner } from "@/components/ui/spinner"
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { roleApi, userGroupApi } from "@/features/identity/identity-api"
import { Advanced, SwitchField, TextField, useSectionForm, type Props } from "@/features/settings/sso-panel"
import { api } from "@/lib/api"
import { t } from "@/lib/i18n"

// 与后端 server/service/mfa.go、sms.go、radius.go、webauthn.go 的配置项一致

export function SaveButton({ pending }: { pending: boolean }) {
  return (
    <div>
      <Button type="submit" disabled={pending}>
        {pending && <Spinner />}
        {t("保存")}
      </Button>
    </div>
  )
}

// ── 多因素认证 ──

const POLICY_KEYS = ["mfa-enforce", "mfa-enforce-roles", "mfa-enforce-groups"] as const
const SMS_KEYS = [
  "mfa-sms-enable",
  "sms-provider",
  "sms-access-key-id",
  "sms-access-key-secret",
  "sms-sign-name",
  "sms-template-code",
  "sms-template-param",
  "sms-sdk-app-id",
  "sms-region",
  "sms-endpoint",
  "sms-code-ttl",
] as const
const RADIUS_KEYS = [
  "mfa-radius-enable",
  "radius-primary",
  "radius-jit",
  "radius-server",
  "radius-secret",
  "radius-auth-method",
  "radius-timeout",
  "radius-nas-identifier",
  "radius-require-message-authenticator",
] as const
const PASSKEY_KEYS = ["mfa-webauthn-enable", "webauthn-passwordless"] as const

const splitIds = (s: string) => s.split(",").map((x) => x.trim()).filter(Boolean)

function PolicyForm({ initial, canEdit }: { initial: Props; canEdit: boolean }) {
  const { values: v, set, save } = useSectionForm(POLICY_KEYS, initial, new Set())
  const mode = String(v["mfa-enforce"] || "off")
  const roles = useQuery({ queryKey: ["roles", "all"], queryFn: roleApi.all, enabled: mode === "selected" })
  const groups = useQuery({ queryKey: ["user-groups", "all"], queryFn: userGroupApi.all, enabled: mode === "selected" })
  const disabled = !canEdit
  const [confirming, setConfirming] = useState(false)
  const [checking, setChecking] = useState(false)
  async function submit() {
    if (mode === "off") return save.mutate()
    setChecking(true)
    try {
      const q = new URLSearchParams({ mode, roles: String(v["mfa-enforce-roles"] ?? ""), groups: String(v["mfa-enforce-groups"] ?? "") })
      const r = await api.get<{ needsSetup: boolean }>(`/account/mfa/enforce-preview?${q}`)
      if (r.needsSetup) setConfirming(true)
      else save.mutate()
    } catch {
      save.mutate()
    } finally {
      setChecking(false)
    }
  }
  return (
    <form
      className="flex flex-col gap-6"
      onSubmit={(e) => {
        e.preventDefault()
        void submit()
      }}
    >
      <AlertDialog open={confirming} onOpenChange={setConfirming}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("你也会被要求设置多因素认证")}</AlertDialogTitle>
            <AlertDialogDescription>{t("你的账号还没有可用的验证方式。保存后，下一次操作会先跳转到多因素认证设置页，完成设置后才能继续使用。")}</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("取消")}</AlertDialogCancel>
            <AlertDialogAction onClick={() => save.mutate()} data-testid="mfa-enforce-confirm">
              {t("保存")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
      <FieldGroup className="max-w-xl gap-4">
        <Field>
          <FieldLabel>{t("强制多因素认证")}</FieldLabel>
          <Tabs value={mode} onValueChange={(x) => !disabled && set("mfa-enforce", x)}>
            <TabsList>
              <TabsTrigger value="off" disabled={disabled} data-testid="mfa-enforce-off">
                {t("不强制")}
              </TabsTrigger>
              <TabsTrigger value="all" disabled={disabled} data-testid="mfa-enforce-all">
                {t("所有用户")}
              </TabsTrigger>
              <TabsTrigger value="selected" disabled={disabled} data-testid="mfa-enforce-selected">
                {t("指定角色或用户组")}
              </TabsTrigger>
            </TabsList>
          </Tabs>
          <FieldDescription>
            {t("还没有验证方式的用户须先完成设置，期间他们的 API 令牌暂停使用；单点登录账号在网页登录时由身份提供方负责")}
          </FieldDescription>
        </Field>
        {mode === "selected" && (
          <>
            <Field>
              <FieldLabel htmlFor="mfa-enforce-roles">{t("角色")}</FieldLabel>
              <MultiSelect
                id="mfa-enforce-roles"
                options={(roles.data ?? []).map((r) => ({ value: r.id, label: r.name }))}
                value={splitIds(String(v["mfa-enforce-roles"] ?? ""))}
                onChange={(ids) => set("mfa-enforce-roles", ids.join(","))}
                loading={roles.isLoading}
                placeholder={t("选择角色")}
              />
            </Field>
            <Field>
              <FieldLabel htmlFor="mfa-enforce-groups">{t("用户组")}</FieldLabel>
              <MultiSelect
                id="mfa-enforce-groups"
                options={(groups.data ?? []).map((g) => ({ value: g.id, label: g.name }))}
                value={splitIds(String(v["mfa-enforce-groups"] ?? ""))}
                onChange={(ids) => set("mfa-enforce-groups", ids.join(","))}
                loading={groups.isLoading}
                placeholder={t("选择用户组")}
              />
            </Field>
          </>
        )}
      </FieldGroup>
      {canEdit && <SaveButton pending={save.isPending || checking} />}
    </form>
  )
}

function SmsForm({ initial, canEdit }: { initial: Props; canEdit: boolean }) {
  const { values: v, set, save } = useSectionForm(SMS_KEYS, initial, new Set(["mfa-sms-enable"]))
  const str = (k: string) => String(v[k] ?? "")
  const provider = str("sms-provider") || "aliyun"
  const disabled = !canEdit
  return (
    <form
      className="flex flex-col gap-6"
      onSubmit={(e) => {
        e.preventDefault()
        save.mutate()
      }}
    >
      <FieldGroup className="max-w-xl gap-4">
        <SwitchField
          id="mfa-sms-enable"
          label={t("短信验证码")}
          hint={t("已设置手机号的用户可用短信验证码登录")}
          disabled={disabled}
          checked={v["mfa-sms-enable"] === true}
          onChange={(c) => set("mfa-sms-enable", c)}
        />
        <Field>
          <FieldLabel htmlFor="sms-provider">{t("服务商")}</FieldLabel>
          <Select value={provider} onValueChange={(x) => set("sms-provider", x)} disabled={disabled}>
            <SelectTrigger id="sms-provider" className="sm:w-60">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="aliyun">{t("阿里云短信服务")}</SelectItem>
              <SelectItem value="tencent">{t("腾讯云短信")}</SelectItem>
            </SelectContent>
          </Select>
        </Field>
        <TextField
          id="sms-access-key-id"
          label={provider === "tencent" ? "SecretId" : "AccessKey ID"}
          disabled={disabled}
          value={str("sms-access-key-id")}
          onChange={(x) => set("sms-access-key-id", x)}
        />
        <TextField
          id="sms-access-key-secret"
          type="password"
          label={provider === "tencent" ? "SecretKey" : "AccessKey Secret"}
          placeholder={initial["sms-access-key-secretSet"] === true ? t("已设置，留空表示不修改") : undefined}
          disabled={disabled}
          value={str("sms-access-key-secret")}
          onChange={(x) => set("sms-access-key-secret", x)}
        />
        {provider === "tencent" && (
          <TextField id="sms-sdk-app-id" label="SmsSdkAppId" disabled={disabled} value={str("sms-sdk-app-id")} onChange={(x) => set("sms-sdk-app-id", x)} />
        )}
        <TextField id="sms-sign-name" label={t("短信签名")} disabled={disabled} value={str("sms-sign-name")} onChange={(x) => set("sms-sign-name", x)} />
        <TextField
          id="sms-template-code"
          label={provider === "tencent" ? t("模板 ID") : t("模板 CODE")}
          placeholder={provider === "tencent" ? "1234567" : "SMS_123456789"}
          hint={provider === "tencent" ? t("模板第一个变量为验证码") : undefined}
          disabled={disabled}
          value={str("sms-template-code")}
          onChange={(x) => set("sms-template-code", x)}
        />
        {provider === "aliyun" && (
          <TextField
            id="sms-template-param"
            label={t("验证码变量名")}
            placeholder="code"
            disabled={disabled}
            value={str("sms-template-param")}
            onChange={(x) => set("sms-template-param", x)}
          />
        )}
        <TextField id="sms-code-ttl" type="number" label={t("验证码有效期")} suffix={t("分钟")} placeholder="5" disabled={disabled} value={str("sms-code-ttl")} onChange={(x) => set("sms-code-ttl", x)} />
        <Advanced>
          {provider === "tencent" && (
            <TextField id="sms-region" label={t("地域")} placeholder="ap-guangzhou" disabled={disabled} value={str("sms-region")} onChange={(x) => set("sms-region", x)} />
          )}
          <TextField id="sms-endpoint" label={t("接口地址")} placeholder={t("官方地址")} disabled={disabled} value={str("sms-endpoint")} onChange={(x) => set("sms-endpoint", x)} />
        </Advanced>
      </FieldGroup>
      {canEdit && <SaveButton pending={save.isPending} />}
    </form>
  )
}

function RadiusForm({ initial, canEdit }: { initial: Props; canEdit: boolean }) {
  const switches = new Set(["mfa-radius-enable", "radius-primary", "radius-jit", "radius-require-message-authenticator"])
  const init = { ...initial, "radius-require-message-authenticator": initial["radius-require-message-authenticator"] ?? "true" }
  const { values: v, set, save } = useSectionForm(RADIUS_KEYS, init, switches)
  const str = (k: string) => String(v[k] ?? "")
  const disabled = !canEdit
  return (
    <form
      className="flex flex-col gap-6"
      onSubmit={(e) => {
        e.preventDefault()
        save.mutate()
      }}
    >
      <FieldGroup className="max-w-xl gap-4">
        <SwitchField
          id="mfa-radius-enable"
          label={t("RADIUS 动态口令")}
          hint={t("服务器只能接受动态口令，不能接受用户的目录密码，否则密码一项就能通过两步验证")}
          disabled={disabled}
          checked={v["mfa-radius-enable"] === true}
          onChange={(c) => {
            set("mfa-radius-enable", c)
            if (c) set("radius-primary", false)
          }}
        />
        <SwitchField
          id="radius-primary"
          label={t("RADIUS 账号登录")}
          hint={t("系统中没有的用户名用 RADIUS 校验密码；与动态口令二选一")}
          disabled={disabled}
          checked={v["radius-primary"] === true}
          onChange={(c) => {
            set("radius-primary", c)
            if (c) set("mfa-radius-enable", false)
          }}
        />
        {v["radius-primary"] === true && (
          <SwitchField
            id="radius-jit"
            label={t("首次登录自动创建账号")}
            hint={t("创建为普通用户，不授予任何资产")}
            disabled={disabled}
            checked={v["radius-jit"] === true}
            onChange={(c) => set("radius-jit", c)}
          />
        )}
        <TextField id="radius-server" label={t("服务器地址")} placeholder="radius.example.com:1812" disabled={disabled} value={str("radius-server")} onChange={(x) => set("radius-server", x)} />
        <TextField
          id="radius-secret"
          type="password"
          label={t("共享密钥")}
          placeholder={initial["radius-secretSet"] === true ? t("已设置，留空表示不修改") : undefined}
          disabled={disabled}
          value={str("radius-secret")}
          onChange={(x) => set("radius-secret", x)}
        />
        <Field>
          <FieldLabel>{t("认证方式")}</FieldLabel>
          <Tabs value={str("radius-auth-method") || "pap"} onValueChange={(x) => !disabled && set("radius-auth-method", x)}>
            <TabsList>
              <TabsTrigger value="pap" disabled={disabled}>
                PAP
              </TabsTrigger>
              <TabsTrigger value="chap" disabled={disabled}>
                CHAP
              </TabsTrigger>
            </TabsList>
          </Tabs>
        </Field>
        <Advanced>
          <TextField id="radius-timeout" type="number" label={t("超时")} suffix={t("秒")} placeholder="5" disabled={disabled} value={str("radius-timeout")} onChange={(x) => set("radius-timeout", x)} />
          <TextField id="radius-nas-identifier" label="NAS-Identifier" placeholder="rst-bastion" disabled={disabled} value={str("radius-nas-identifier")} onChange={(x) => set("radius-nas-identifier", x)} />
          <SwitchField
            id="radius-require-message-authenticator"
            label={t("要求 Message-Authenticator")}
            hint={t("防御 BlastRADIUS，服务器不支持时才关闭")}
            disabled={disabled}
            checked={v["radius-require-message-authenticator"] === true}
            onChange={(c) => set("radius-require-message-authenticator", c)}
          />
        </Advanced>
      </FieldGroup>
      {canEdit && <SaveButton pending={save.isPending} />}
    </form>
  )
}

function PasskeyForm({ initial, canEdit }: { initial: Props; canEdit: boolean }) {
  const { values: v, set, save } = useSectionForm(PASSKEY_KEYS, initial, new Set(PASSKEY_KEYS))
  const disabled = !canEdit
  return (
    <form
      className="flex flex-col gap-6"
      onSubmit={(e) => {
        e.preventDefault()
        save.mutate()
      }}
    >
      <FieldGroup className="max-w-xl gap-4">
        <SwitchField
          id="mfa-webauthn-enable"
          label={t("通行密钥")}
          hint={t("用户可在个人中心登记安全密钥、指纹或面容；需要使用域名访问")}
          disabled={disabled}
          checked={v["mfa-webauthn-enable"] === true}
          onChange={(c) => set("mfa-webauthn-enable", c)}
        />
        <SwitchField
          id="webauthn-passwordless"
          label={t("通行密钥免密登录")}
          hint={t("本地账号可直接用通行密钥登录，不输入密码")}
          disabled={disabled}
          checked={v["webauthn-passwordless"] === true}
          onChange={(c) => set("webauthn-passwordless", c)}
        />
      </FieldGroup>
      {canEdit && <SaveButton pending={save.isPending} />}
    </form>
  )
}

/** 多因素认证：强制策略、短信、RADIUS、通行密钥。身份验证器（TOTP）始终可用 */
export function MfaSections({ initial, canEdit }: { initial: Props; canEdit: boolean }) {
  const sections = [
    { id: "policy", title: t("多因素认证策略"), body: <PolicyForm initial={initial} canEdit={canEdit} /> },
    { id: "sms", title: t("短信验证码"), body: <SmsForm initial={initial} canEdit={canEdit} /> },
    { id: "radius", title: "RADIUS", body: <RadiusForm initial={initial} canEdit={canEdit} /> },
    { id: "passkey", title: t("通行密钥"), body: <PasskeyForm initial={initial} canEdit={canEdit} /> },
  ]
  return (
    <>
      <Separator />
      {sections.map((s, i) => (
        <div key={s.id} className="contents">
          {i > 0 && <Separator />}
          <section className="flex flex-col gap-4" aria-labelledby={`mfa-${s.id}-title`}>
            <h3 id={`mfa-${s.id}-title`} className="text-sm font-semibold">
              {s.title}
            </h3>
            {s.body}
          </section>
        </div>
      ))}
    </>
  )
}
