// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { useState, type ReactNode } from "react"
import { useMutation, useQueryClient } from "@tanstack/react-query"
import { PlugZapIcon, RefreshCwIcon, TriangleAlertIcon } from "lucide-react"
import { toast } from "sonner"

import { Alert, AlertDescription } from "@/components/reui/alert"
import { Button } from "@/components/ui/button"
import { Field, FieldDescription, FieldGroup, FieldLabel } from "@/components/ui/field"
import { InputGroup, InputGroupAddon, InputGroupInput, InputGroupText } from "@/components/ui/input-group"
import { Separator } from "@/components/ui/separator"
import { Spinner } from "@/components/ui/spinner"
import { Switch } from "@/components/ui/switch"
import { ee } from "@/ee-registry"
import { MfaSections, SaveButton } from "@/features/settings/mfa-panel"
import { api } from "@/lib/api"
import { t, translateMessage } from "@/lib/i18n"

export type Props = Record<string, string | boolean>

// 与后端 server/service/ldap.go 的配置项一致
const LDAP_KEYS = [
  "enable-ldap",
  "ldap-url",
  "ldap-start-tls",
  "ldap-skip-verify",
  "ldap-bind-dn",
  "ldap-bind-password",
  "ldap-base-dn",
  "ldap-user-filter",
  "ldap-attr-username",
  "ldap-attr-nickname",
  "ldap-attr-mail",
  "ldap-attr-uid",
  "ldap-jit",
  "ldap-sync-interval",
] as const
// 开关项：设置页统一读取的是字符串 "true" / "false"
const SWITCH_KEYS = new Set(["enable-ldap", "ldap-start-tls", "ldap-skip-verify", "ldap-jit"])
export const isOn = (v: unknown) => v === true || v === "true"

// 目录类型预设：用户过滤器与登录名、昵称属性
const PRESETS = {
  ad: { "ldap-user-filter": "(&(objectClass=user)(sAMAccountName={username}))", "ldap-attr-username": "sAMAccountName", "ldap-attr-nickname": "displayName" },
  openldap: { "ldap-user-filter": "(&(objectClass=inetOrgPerson)(uid={username}))", "ldap-attr-username": "uid", "ldap-attr-nickname": "cn" },
}

type LdapTestResult = { count: number; sample: { username: string; nickname: string; mail: string }[] }
type LdapSyncResult = { created: number; updated: number; renamed: number; disabled: number; skipped: number; failed: number; errors: string[]; notes: string[] }

const errMsg = (e: unknown, fallback: string) => (e instanceof Error ? e.message : fallback)

export function useSectionForm(keys: readonly string[], initial: Props, switches: ReadonlySet<string> = SWITCH_KEYS) {
  const queryClient = useQueryClient()
  const [values, setValues] = useState<Props>(() => Object.fromEntries(keys.map((k) => [k, switches.has(k) ? isOn(initial[k]) : (initial[k] ?? "")])))
  const set = (k: string, v: string | boolean) => setValues((p) => ({ ...p, [k]: v }))
  const body = () => Object.fromEntries(keys.map((k) => [k, typeof values[k] === "boolean" ? String(values[k]) : String(values[k] ?? "")]))
  const save = useMutation({
    mutationFn: () => api.put<null>("/properties", body()),
    onSuccess: () => {
      toast.success(t("已保存"))
      void queryClient.invalidateQueries({ queryKey: ["properties"] })
      // 登录页的单点登录与通行密钥按钮
      void queryClient.invalidateQueries({ queryKey: ["login"] })
    },
    onError: (e) => toast.error(errMsg(e, t("保存失败"))),
  })
  return { values, set, save }
}

type FieldProps = { id: string; label: string; hint?: ReactNode; disabled: boolean }

export function TextField({ id, label, hint, disabled, value, onChange, placeholder, type = "text", suffix }: FieldProps & { value: string; onChange: (v: string) => void; placeholder?: string; type?: "text" | "password" | "number"; suffix?: string }) {
  return (
    <Field>
      <FieldLabel htmlFor={id}>{label}</FieldLabel>
      <InputGroup className={type === "number" ? "sm:w-40" : undefined}>
        <InputGroupInput
          id={id}
          type={type === "password" ? "password" : "text"}
          inputMode={type === "number" ? "numeric" : undefined}
          autoComplete={type === "password" ? "new-password" : "off"}
          placeholder={placeholder}
          disabled={disabled}
          value={value}
          onChange={(e) => onChange(e.target.value)}
        />
        {suffix && (
          <InputGroupAddon align="inline-end">
            <InputGroupText>{suffix}</InputGroupText>
          </InputGroupAddon>
        )}
      </InputGroup>
      {hint && <FieldDescription>{hint}</FieldDescription>}
    </Field>
  )
}

export function SwitchField({ id, label, hint, disabled, checked, onChange }: FieldProps & { checked: boolean; onChange: (v: boolean) => void }) {
  return (
    <Field orientation="horizontal" className="justify-between">
      <div className="flex flex-col gap-0.5">
        <FieldLabel htmlFor={id}>{label}</FieldLabel>
        {hint && <FieldDescription>{hint}</FieldDescription>}
      </div>
      <Switch id={id} checked={checked} disabled={disabled} onCheckedChange={onChange} />
    </Field>
  )
}

export function Advanced({ children }: { children: ReactNode }) {
  return (
    <details className="group">
      <summary className="text-muted-foreground hover:text-foreground cursor-pointer text-sm transition-colors">{t("高级选项")}</summary>
      <FieldGroup className="mt-4 gap-4">{children}</FieldGroup>
    </details>
  )
}

function LdapForm({ initial, canEdit }: { initial: Props; canEdit: boolean }) {
  const { values: v, set, save } = useSectionForm(LDAP_KEYS, initial)
  const str = (k: string) => String(v[k] ?? "")
  const passwordSet = initial["ldap-bind-passwordSet"] === true
  const [result, setResult] = useState<LdapTestResult | null>(null)
  const disabled = !canEdit

  const test = useMutation({
    mutationFn: () =>
      api.post<LdapTestResult>("/ldap-test", {
        url: str("ldap-url"),
        startTls: v["ldap-start-tls"] === true,
        skipVerify: v["ldap-skip-verify"] === true,
        bindDn: str("ldap-bind-dn"),
        bindPassword: str("ldap-bind-password"),
        baseDn: str("ldap-base-dn"),
        userFilter: str("ldap-user-filter"),
        attrUsername: str("ldap-attr-username"),
        attrNickname: str("ldap-attr-nickname"),
        attrMail: str("ldap-attr-mail"),
        attrUid: str("ldap-attr-uid"),
      }),
    onMutate: () => setResult(null),
    onSuccess: setResult,
    onError: (e) => toast.error(errMsg(e, t("连接失败"))),
  })
  const sync = useMutation({
    mutationFn: () => api.post<LdapSyncResult>("/ldap-user-sync"),
    onSuccess: (r) => {
      const summary = t("新建 {created}，更新 {updated}，改名 {renamed}，停用 {disabled}，重名跳过 {skipped}，失败 {failed}", { created: r.created, updated: r.updated, renamed: r.renamed, disabled: r.disabled, skipped: r.skipped, failed: r.failed })
      const details = [...r.errors, ...r.notes].map(translateMessage)
      const description = <span className="whitespace-pre-line">{[summary, ...details].join("\n")}</span>
      if (r.failed > 0) toast.warning(t("同步完成，部分用户失败"), { description, duration: 15000 })
      else toast.success(t("同步完成"), { description, duration: details.length > 0 ? 15000 : undefined })
    },
    onError: (e) => toast.error(errMsg(e, t("同步失败"))),
  })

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
          id="sso-enable-ldap"
          label={t("启用 LDAP 登录")}
          hint={t("本地账号仍用本地密码登录")}
          disabled={disabled}
          checked={v["enable-ldap"] === true}
          onChange={(c) => set("enable-ldap", c)}
        />
        <TextField id="sso-ldap-url" label={t("服务器地址")} placeholder="ldaps://dc.example.com:636" disabled={disabled} value={str("ldap-url")} onChange={(x) => set("ldap-url", x)} />
        <SwitchField id="sso-ldap-start-tls" label="StartTLS" hint={t("仅用于 ldap:// 地址")} disabled={disabled} checked={v["ldap-start-tls"] === true} onChange={(c) => set("ldap-start-tls", c)} />
        {/^ldap:\/\//i.test(str("ldap-url").trim()) && v["ldap-start-tls"] !== true && (
          <Alert variant="warning" data-testid="ldap-plaintext-warning">
            <TriangleAlertIcon aria-hidden="true" />
            <AlertDescription>{t("ldap:// 未开启 StartTLS 时，绑定密码和用户密码以明文传输")}</AlertDescription>
          </Alert>
        )}
        <TextField id="sso-ldap-bind-dn" label={t("绑定 DN")} placeholder="cn=bastion,ou=services,dc=example,dc=com" disabled={disabled} value={str("ldap-bind-dn")} onChange={(x) => set("ldap-bind-dn", x)} />
        <TextField
          id="sso-ldap-bind-password"
          type="password"
          label={t("绑定密码")}
          placeholder={passwordSet ? t("已设置，留空表示不修改") : undefined}
          disabled={disabled}
          value={str("ldap-bind-password")}
          onChange={(x) => set("ldap-bind-password", x)}
        />
        <TextField id="sso-ldap-base-dn" label={t("搜索起点（Base DN）")} placeholder="dc=example,dc=com" disabled={disabled} value={str("ldap-base-dn")} onChange={(x) => set("ldap-base-dn", x)} />
        <Field>
          <FieldLabel htmlFor="sso-ldap-user-filter">{t("用户过滤器")}</FieldLabel>
          <InputGroup>
            <InputGroupInput
              id="sso-ldap-user-filter"
              className="font-mono text-xs"
              placeholder="(uid={username})"
              autoComplete="off"
              disabled={disabled}
              value={str("ldap-user-filter")}
              onChange={(e) => set("ldap-user-filter", e.target.value)}
            />
          </InputGroup>
          <div className="flex flex-wrap items-center gap-2">
            <Button type="button" size="xs" variant="outline" disabled={disabled} onClick={() => Object.entries(PRESETS.ad).forEach(([k, x]) => set(k, x))}>
              Active Directory
            </Button>
            <Button type="button" size="xs" variant="outline" disabled={disabled} onClick={() => Object.entries(PRESETS.openldap).forEach(([k, x]) => set(k, x))}>
              OpenLDAP
            </Button>
            <FieldDescription>{t("{username} 替换为登录名")}</FieldDescription>
          </div>
        </Field>
        <SwitchField id="sso-ldap-jit" label={t("首次登录自动创建账号")} hint={t("创建为普通用户，不授予任何资产")} disabled={disabled} checked={v["ldap-jit"] === true} onChange={(c) => set("ldap-jit", c)} />
        <TextField id="sso-ldap-sync-interval" type="number" label={t("定时同步")} suffix={t("小时")} placeholder="0" hint={t("0 表示不定时同步")} disabled={disabled} value={str("ldap-sync-interval")} onChange={(x) => set("ldap-sync-interval", x)} />
        <Advanced>
          <TextField id="sso-ldap-attr-username" label={t("登录名属性")} placeholder={t("取自用户过滤器")} disabled={disabled} value={str("ldap-attr-username")} onChange={(x) => set("ldap-attr-username", x)} />
          <TextField id="sso-ldap-attr-nickname" label={t("昵称属性")} placeholder="cn" disabled={disabled} value={str("ldap-attr-nickname")} onChange={(x) => set("ldap-attr-nickname", x)} />
          <TextField id="sso-ldap-attr-mail" label={t("邮箱属性")} placeholder="mail" disabled={disabled} value={str("ldap-attr-mail")} onChange={(x) => set("ldap-attr-mail", x)} />
          <TextField id="sso-ldap-attr-uid" label={t("唯一标识属性")} placeholder="objectGUID / entryUUID" hint={t("留空时自动识别")} disabled={disabled} value={str("ldap-attr-uid")} onChange={(x) => set("ldap-attr-uid", x)} />
          <SwitchField id="sso-ldap-skip-verify" label={t("跳过证书校验")} hint={t("仅用于测试环境")} disabled={disabled} checked={v["ldap-skip-verify"] === true} onChange={(c) => set("ldap-skip-verify", c)} />
        </Advanced>
      </FieldGroup>
      {result && (
        <p className="text-sm" role="status" data-testid="ldap-test-result">
          {t("连接成功，找到 {count} 个用户", { count: result.count })}
          {result.sample.length > 0 && <span className="text-muted-foreground">{"：" + result.sample.map((s) => s.username).join("、")}</span>}
        </p>
      )}
      {canEdit && (
        <div className="flex flex-wrap gap-2">
          <Button type="submit" disabled={save.isPending}>
            {save.isPending && <Spinner />}
            {t("保存")}
          </Button>
          <Button type="button" variant="outline" disabled={test.isPending} onClick={() => test.mutate()}>
            {test.isPending ? <Spinner /> : <PlugZapIcon aria-hidden="true" />}
            {t("测试连接")}
          </Button>
          <Button type="button" variant="outline" disabled={!isOn(initial["enable-ldap"]) || sync.isPending} onClick={() => sync.mutate()}>
            {sync.isPending ? <Spinner /> : <RefreshCwIcon aria-hidden="true" />}
            {t("立即同步")}
          </Button>
        </div>
      )}
    </form>
  )
}

/** 单点登录回调和通行密钥都以这个地址为准 */
function ExternalUrlForm({ initial, canEdit }: { initial: Props; canEdit: boolean }) {
  const { values: v, set, save } = useSectionForm(["external-url"], initial)
  return (
    <form
      className="flex flex-col gap-6"
      onSubmit={(e) => {
        e.preventDefault()
        save.mutate()
      }}
    >
      <FieldGroup className="max-w-xl gap-4">
        <TextField
          id="sso-external-url"
          label={t("外部访问地址")}
          placeholder={window.location.origin}
          hint={t("经反向代理访问时填写，留空按当前地址生成")}
          disabled={!canEdit}
          value={String(v["external-url"] ?? "")}
          onChange={(x) => set("external-url", x)}
        />
      </FieldGroup>
      {canEdit && <SaveButton pending={save.isPending} />}
    </form>
  )
}

/** 系统设置 → 登录认证：外部访问地址、LDAP/AD、多因素认证；OIDC 与企业微信、钉钉、飞书由企业版提供 */
export function SsoPanel({ initial, canEdit }: { initial: Props; canEdit: boolean }) {
  return (
    <div className="flex flex-col gap-8">
      <ExternalUrlForm initial={initial} canEdit={canEdit} />
      <Separator />
      <section className="flex flex-col gap-4" aria-labelledby="sso-ldap-title">
        <h3 id="sso-ldap-title" className="text-sm font-semibold">
          LDAP / Active Directory
        </h3>
        <LdapForm initial={initial} canEdit={canEdit} />
      </section>
      {ee.SsoSettings && <ee.SsoSettings initial={initial} canEdit={canEdit} />}
      <MfaSections initial={initial} canEdit={canEdit} />
    </div>
  )
}
