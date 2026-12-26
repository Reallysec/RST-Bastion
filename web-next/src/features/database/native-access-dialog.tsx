// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { useEffect, useState } from "react"
import { useMutation, useQuery } from "@tanstack/react-query"
import { CheckIcon, CopyIcon, KeyRoundIcon } from "lucide-react"

import { Alert, AlertDescription } from "@/components/reui/alert"
import { Button } from "@/components/ui/button"
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { Field, FieldDescription, FieldLabel } from "@/components/ui/field"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { assetAccountApi } from "@/features/assets/asset-api"
import { useMfaStatus, useStepUp } from "@/features/profile/mfa-section"
import { t, translateMessage } from "@/lib/i18n"
import { dbApi, type NativeToken } from "./db-api"

const sq = (s: string) => `'${s.replace(/'/g, `'\\''`)}'`

/** 常用客户端的连接命令（令牌就是用户名和密码，客户端从不接触资产的真实密码） */
function commandFor(tok: NativeToken) {
  const db = tok.database
  switch (tok.protocol) {
    case "mysql":
      return `mysql -h ${tok.host} -P ${tok.port} -u ${tok.username} -p${sq(tok.password)}${db ? ` ${sq(db)}` : ""}`
    case "postgresql":
      return `PGPASSWORD=${sq(tok.password)} psql -h ${tok.host} -p ${tok.port} -U ${tok.username} -d ${sq(db || "postgres")}`
    default:
      return `redis-cli -h ${tok.host} -p ${tok.port}${tok.tls ? " --tls" : ""} --user ${tok.username} --pass ${sq(tok.password)}${db && db !== "0" ? ` -n ${db}` : ""}`
  }
}

function CopyField({ label, value, mono = true }: { label: string; value: string; mono?: boolean }) {
  const [copied, setCopied] = useState(false)
  return (
    <div className="flex min-w-0 items-center gap-2">
      <span className="text-muted-foreground w-16 shrink-0 text-xs">{label}</span>
      <code className={`bg-muted min-w-0 flex-1 truncate rounded px-2 py-1 text-xs ${mono ? "font-mono" : ""}`} title={value}>
        {value}
      </code>
      <Button
        size="icon-xs"
        variant="ghost"
        aria-label={t("复制{label}", { label })}
        onClick={() => {
          void navigator.clipboard?.writeText(value).then(() => {
            setCopied(true)
            window.setTimeout(() => setCopied(false), 1500)
          })
        }}
      >
        {copied ? <CheckIcon aria-hidden="true" /> : <CopyIcon aria-hidden="true" />}
      </Button>
    </div>
  )
}

function useCountdown(until: number | undefined) {
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    if (!until) return
    const id = window.setInterval(() => setNow(Date.now()), 1000)
    return () => window.clearInterval(id)
  }, [until])
  return until ? Math.max(0, Math.round((until - now) / 1000)) : 0
}

/** 签发原生客户端的短期令牌：令牌只对这个资产、账号和当前用户有效，有效期和可连接次数有限 */
export function NativeAccessDialog({
  asset,
  accountId: fixedAccount,
  onOpenChange,
}: {
  asset: { id: string; name: string; protocol: string }
  /** 已选定的账号（控制台里），未定时在对话框里选 */
  accountId?: string
  onOpenChange: (open: boolean) => void
}) {
  const proxy = useQuery({ queryKey: ["db-proxy"], queryFn: dbApi.proxy, staleTime: 60_000 })
  const options = useQuery({
    queryKey: ["account-options", asset.id],
    queryFn: () => assetAccountApi.options(asset.id),
    enabled: fixedAccount === undefined,
    retry: false,
  })
  const [picked, setPicked] = useState<string | undefined>(undefined)
  const accountId = fixedAccount ?? picked ?? options.data?.[0]?.id ?? ""
  // 与内置 SSH 的原生客户端令牌相同的二次验证：需要多因素认证时选择任一已登记方式
  const mfa = useMfaStatus()
  const stepUp = useStepUp(mfa.data?.required ? (mfa.data.methods ?? []) : [])
  const needsSetup = Boolean(mfa.data?.needsSetup)
  const issue = useMutation({ mutationFn: async () => dbApi.issueToken(asset.id, accountId, await stepUp.resolve()) })
  const revoke = useMutation({ mutationFn: () => dbApi.revokeTokens(asset.id), onSuccess: () => issue.reset() })
  const tok = issue.data
  const left = useCountdown(tok?.expiresAt)
  const port = proxy.data ? (proxy.data[asset.protocol as "mysql" | "postgresql" | "redis"] ?? 0) : undefined
  const disabled = port === 0

  return (
    <Dialog open onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>{t("客户端连接")}</DialogTitle>
          <DialogDescription>
            {t("{name}：令牌即用户名和密码，不暴露资产的真实密码。", { name: asset.name })}{" "}
            {t("需要授权策略允许下载（导出）。")}
          </DialogDescription>
        </DialogHeader>
        <div className="flex min-w-0 flex-col gap-4">
          {disabled && (
            <Alert variant="warning">
              <AlertDescription>{t("管理员没有开启该类数据库的客户端代理（配置项 dbproxy）。")}</AlertDescription>
            </Alert>
          )}
          {!disabled && proxy.data && !proxy.data.tls && (
            <Alert variant="warning" data-testid="db-proxy-plaintext">
              <AlertDescription>{t("代理未启用 TLS，令牌与数据以明文传输。")}</AlertDescription>
            </Alert>
          )}
          {fixedAccount === undefined && (options.data?.length ?? 0) > 1 && !tok && (
            <Field>
              <FieldLabel>{t("登录账号")}</FieldLabel>
              <Select value={accountId || "__default__"} onValueChange={(v) => setPicked(v === "__default__" ? "" : v)}>
                <SelectTrigger aria-label={t("登录账号")} className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {options.data!.map((o) => (
                    <SelectItem key={o.id || "default"} value={o.id || "__default__"}>
                      {o.name}（{o.username}）
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </Field>
          )}
          {needsSetup && (
            <Alert variant="destructive">
              <AlertDescription>{t("请先在个人中心登记多因素认证方式")}</AlertDescription>
            </Alert>
          )}
          {!tok && stepUp.fields}
          {issue.error && (
            <Alert variant="destructive">
              <AlertDescription>{issue.error instanceof Error ? translateMessage(issue.error.message) : String(issue.error)}</AlertDescription>
            </Alert>
          )}
          {tok && (
            <div className="flex flex-col gap-2" aria-label={t("连接信息")} role="group">
              <CopyField label={t("主机")} value={tok.host} />
              <CopyField label={t("端口")} value={String(tok.port)} />
              <CopyField label={t("用户名")} value={tok.username} />
              <CopyField label={t("密码")} value={tok.password} />
              {tok.database && <CopyField label={t("数据库")} value={tok.database} />}
              <CopyField label={t("命令")} value={commandFor(tok)} />
              <FieldDescription>
                {left > 0
                  ? t("{seconds} 秒内有效，最多建立 {count} 个连接；已建立的连接不受有效期影响。", { seconds: left, count: tok.maxUses })
                  : t("令牌已过期，请重新生成。")}
              </FieldDescription>
            </div>
          )}
        </div>
        <DialogFooter>
          {tok && (
            <Button
              variant="ghost"
              className="sm:mr-auto"
              title={t("作废您在该资产上签发的全部令牌，已建立的连接不受影响")}
              disabled={revoke.isPending}
              onClick={() => revoke.mutate()}
            >
              {t("作废令牌")}
            </Button>
          )}
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            {t("关闭")}
          </Button>
          <Button
            disabled={disabled || port === undefined || issue.isPending || mfa.isLoading || needsSetup || !stepUp.ready}
            onClick={() => issue.mutate()}
            data-testid="db-token-issue"
          >
            <KeyRoundIcon aria-hidden="true" />
            {tok ? t("重新生成") : t("生成令牌")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
