// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { useRef, useState } from "react"
import { locale, t, translateMessage } from "@/lib/i18n"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { CheckIcon, DownloadIcon, FileKeyIcon, MinusIcon, RefreshCwIcon, ShieldAlertIcon, TriangleAlertIcon } from "lucide-react"
import { toast } from "sonner"

import { Alert, AlertDescription } from "@/components/reui/alert"
import { Badge } from "@/components/reui/badge"
import { Button } from "@/components/ui/button"
import { Field, FieldDescription, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { Separator } from "@/components/ui/separator"
import { Spinner } from "@/components/ui/spinner"
import { Textarea } from "@/components/ui/textarea"
import { api, tokenStore } from "@/lib/api"

import { TrialLink } from "./trial-link"
import type { Feature, LicenseStatus } from "./use-license"

const EDITION: Record<LicenseStatus["edition"], string> = {
  community: t("社区版"),
  free: t("免费版"),
  trial: t("试用版"),
  professional: t("专业版"),
  enterprise: t("企业版"),
}

const STATE: Record<LicenseStatus["state"], { label: string; variant: "success-light" | "warning-light" | "destructive-light" | "info-light" }> = {
  active: { label: t("已生效"), variant: "success-light" },
  expired: { label: t("已过期"), variant: "warning-light" },
  revoked: { label: t("已吊销"), variant: "destructive-light" },
  invalid: { label: t("无效"), variant: "destructive-light" },
  unlicensed: { label: t("未导入授权"), variant: "info-light" },
}

// 需要授权的功能；其余功能在所有版本里都可用
const FEATURES = [
  { key: "sso", label: t("单点登录"), hint: t("OIDC、企业微信、钉钉、飞书") },
  { key: "tickets", label: t("工单审批"), hint: t("资产申请、登录审批") },
  { key: "command_review", label: t("命令复核"), hint: t("高危命令人工复核，通过后才执行") },
  { key: "account_automation", label: t("账号自动化"), hint: t("账号模板、推送、改密与发现") },
  { key: "file_distribution", label: t("文件分发与剧本"), hint: t("批量分发文件、按步骤执行脚本") },
  { key: "compliance_reports", label: t("合规报表"), hint: t("按时间范围汇总审计数据，可打印、导出和每月自动发送") },
  { key: "session_sharing", label: t("会话共享协作"), hint: t("在线会话共享观看与协同操作") },
  { key: "multi_org", label: t("多组织"), hint: t("按组织隔离资产、授权与审计数据") },
] satisfies { key: Feature; label: string; hint: string }[]

// 到期时间按 UTC 签发（如 23:59:59Z），只显示日期会因时区差一天，带上本地时间
const fmtDate = (s?: string) => (s ? new Date(s).toLocaleString(locale, { dateStyle: "medium", timeStyle: "short" }) : "—")
const limit = (n: number) => (n < 0 ? t("不限") : String(n))

function Usage({ label, used, max }: { label: string; used: number; max: number }) {
  const pct = max < 0 ? 0 : Math.min(100, Math.round((used / Math.max(max, 1)) * 100))
  const over = max >= 0 && used >= max
  return (
    <div className="flex flex-col gap-1.5">
      <div className="flex items-baseline justify-between text-sm">
        <span className="text-muted-foreground">{label}</span>
        <span className="tabular-nums">
          {used} / {limit(max)}
        </span>
      </div>
      {max >= 0 && (
        <div className="h-1.5 overflow-hidden rounded-full bg-muted" role="progressbar" aria-label={label} aria-valuenow={pct} aria-valuemin={0} aria-valuemax={100}>
          <div className={over ? "h-full bg-warning" : "h-full bg-primary"} style={{ width: `${pct}%` }} />
        </div>
      )}
    </div>
  )
}

export function LicensePanel() {
  const queryClient = useQueryClient()
  const fileInput = useRef<HTMLInputElement>(null)
  const [draft, setDraft] = useState("")
  const [customer, setCustomer] = useState("")
  const [downloading, setDownloading] = useState(false)
  const status = useQuery({ queryKey: ["license"], queryFn: () => api.get<LicenseStatus>("/license") })

  const sync = useMutation({
    mutationFn: () => api.post<LicenseStatus>("/license/sync"),
    onSuccess: (s) => {
      queryClient.setQueryData(["license"], s)
      if (s.warning) toast.warning(t("同步未成功，详见页面提示"))
      else toast.success(t("已与授权服务器同步"))
    },
    onError: (e) => toast.error(e instanceof Error ? e.message : t("同步失败")),
  })

  const install = useMutation({
    mutationFn: (license: string) => api.post<LicenseStatus>("/license", { license }),
    onSuccess: (s) => {
      queryClient.setQueryData(["license"], s)
      setDraft("")
      toast.success(t("授权已导入：{edition}", { edition: EDITION[s.edition] }))
    },
    onError: (e) => toast.error(e instanceof Error ? e.message : t("导入失败")),
  })

  const pickFile = async (file: File) => {
    if (file.size > 64 * 1024) return toast.error(t("文件过大，请确认选择的是授权文件（.lic）"))
    install.mutate(await file.text())
  }

  const downloadRequest = async () => {
    setDownloading(true)
    try {
      const token = tokenStore.get()
      const res = await fetch(`/api/license/fingerprint-request?${new URLSearchParams({ customerId: customer.trim() })}`, {
        headers: token ? { "X-Auth-Token": token } : {},
      })
      const text = await res.text()
      const body = JSON.parse(text) as { fmt?: string; message?: string }
      // 出错时后端返回统一的 {code, message}；成功时是指纹申请文件本身
      if (!res.ok || body.fmt !== "rstlic-fpreq") throw new Error(body.message || t("生成失败"))
      const a = document.createElement("a")
      a.href = URL.createObjectURL(new Blob([text], { type: "application/json" }))
      a.download = `${customer.trim() || "bastion"}.fpreq`
      a.click()
      URL.revokeObjectURL(a.href)
    } catch (e) {
      toast.error(e instanceof Error ? e.message : t("生成失败"))
    } finally {
      setDownloading(false)
    }
  }

  if (status.isLoading || !status.data) {
    return (
      <div className="flex h-40 items-center justify-center">
        <Spinner />
      </div>
    )
  }
  const s = status.data
  const state = STATE[s.state]
  const community = s.edition === "community"

  return (
    <div className="flex max-w-3xl flex-col gap-6">
      <section className="flex flex-col gap-4" aria-labelledby="license-edition">
        <div className="flex flex-wrap items-center gap-3">
          <h3 id="license-edition" className="text-lg font-semibold">
            {EDITION[s.edition]}
          </h3>
          {!community && <Badge variant={state.variant}>{state.label}</Badge>}
          {s.licenseId && (
            <Button variant="outline" size="sm" className="ms-auto" disabled={sync.isPending} onClick={() => sync.mutate()}>
              {sync.isPending ? <Spinner /> : <RefreshCwIcon aria-hidden="true" />}
              {t("立即同步")}
            </Button>
          )}
        </div>
        {s.warning && (
          <Alert variant="warning">
            <TriangleAlertIcon aria-hidden="true" />
            <AlertDescription>{translateMessage(s.warning)}</AlertDescription>
          </Alert>
        )}
        {s.message && (
          <Alert variant={s.state === "expired" ? "warning" : "destructive"}>
            <ShieldAlertIcon aria-hidden="true" />
            <AlertDescription>{t("{message}。当前按免费版运行，已有数据不受影响。", { message: translateMessage(s.message) })}</AlertDescription>
          </Alert>
        )}
        {s.licenseId && (
          <dl className="grid grid-cols-1 gap-x-6 gap-y-2 text-sm sm:grid-cols-2">
            {[
              [t("授权编号"), s.licenseId],
              [t("客户"), s.customer || "—"],
              [t("到期时间"), fmtDate(s.expiresAt)],
              [t("授权方式"), s.mode === "offline" ? t("离线授权") : t("在线授权")],
              ...(s.mode === "online" ? [[t("最近同步"), fmtDate(s.lastSyncAt)]] : []),
            ].map(([k, v]) => (
              <div key={k} className="flex min-w-0 gap-3">
                <dt className="w-16 shrink-0 text-muted-foreground">{k}</dt>
                <dd className="min-w-0 truncate" title={v}>
                  {v}
                </dd>
              </div>
            ))}
          </dl>
        )}
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
          <Usage label={t("资产")} used={s.usage.assets} max={s.maxAssets} />
          <Usage label={t("用户")} used={s.usage.users} max={s.maxUsers} />
        </div>
        {s.maxAssets >= 0 && s.usage.assets > s.maxAssets && (
          <p className="text-sm text-muted-foreground">
            {t("资产数超出授权数量（{used} / {max}），使用不受影响，续费时请按实际数量增购。", { used: s.usage.assets, max: s.maxAssets })}
          </p>
        )}
      </section>

      <section className="flex flex-col gap-3" aria-labelledby="license-features">
        <h4 id="license-features" className="text-sm font-medium">
          {t("增强能力")}
        </h4>
        <ul className="grid grid-cols-1 gap-2 sm:grid-cols-3">
          {FEATURES.map((f) => {
            const on = s.features.includes(f.key)
            return (
              <li key={f.key} className="flex items-start gap-2 rounded-md border p-3 text-sm">
                {on ? <CheckIcon className="mt-0.5 size-4 shrink-0 text-success" aria-hidden="true" /> : <MinusIcon className="mt-0.5 size-4 shrink-0 text-muted-foreground" aria-hidden="true" />}
                <div className="flex min-w-0 flex-col">
                  <span>
                    {f.label}
                    <span className="sr-only">{on ? t("（已开通）") : t("（未开通）")}</span>
                  </span>
                  <span className="text-xs text-muted-foreground">{f.hint}</span>
                </div>
              </li>
            )
          })}
        </ul>
        <p className="text-xs text-muted-foreground">{community ? t("资产与数据库接入、审计、计划任务、多因素认证、LDAP 等其他功能在社区版中全部可用，不限资产和用户数量。") : t("资产与数据库接入、审计、计划任务、多因素认证、LDAP 等其他功能不需要授权。")}</p>
      </section>

      {s.state !== "active" && (
        <section className="flex flex-col gap-3 rounded-md border p-4 sm:flex-row sm:items-center" aria-labelledby="license-trial">
          <div className="flex min-w-0 flex-col gap-1">
            <h4 id="license-trial" className="text-sm font-medium">
              {t("试用专业版")}
            </h4>
            <p className="text-sm text-muted-foreground">{community
                ? t("社区版不能导入授权。请先备份，再把程序或镜像换成企业版（数据保留），然后在企业版的本页导入授权码。")
                : t("在官网提交申请，收到授权码后在下方导入。")}</p>
          </div>
          <Button variant="outline" className="shrink-0 sm:ms-auto" asChild>
            <TrialLink />
          </Button>
        </section>
      )}

      {!community && (
        <>
          <Separator />

          <section className="flex flex-col gap-3" aria-labelledby="license-import">
            <h4 id="license-import" className="text-sm font-medium">
              {t("导入授权")}
            </h4>
            <Field>
              <FieldLabel htmlFor="license-text">{t("授权码")}</FieldLabel>
              <Textarea
                id="license-text"
                rows={3}
                className="font-mono text-xs break-all"
                placeholder={t("粘贴授权码（在线授权会自动激活本机），或直接选择离线授权文件")}
                value={draft}
                onChange={(e) => setDraft(e.target.value)}
              />
            </Field>
            <div className="flex flex-wrap gap-2">
              <Button disabled={!draft.trim() || install.isPending} onClick={() => install.mutate(draft)}>
                {install.isPending && <Spinner />}
                {t("导入")}
              </Button>
              <Button variant="outline" disabled={install.isPending} onClick={() => fileInput.current?.click()}>
                <FileKeyIcon aria-hidden="true" />
                {t("选择授权文件（.lic）")}
              </Button>
              <input
                ref={fileInput}
                type="file"
                accept=".lic,application/json"
                hidden
                onChange={(e) => {
                  const f = e.target.files?.[0]
                  if (f) void pickFile(f)
                  e.target.value = ""
                }}
              />
            </div>
          </section>

          <section className="flex flex-col gap-3" aria-labelledby="license-offline">
            <h4 id="license-offline" className="text-sm font-medium">
              {t("离线授权申请")}
            </h4>
            <p className="text-sm text-muted-foreground">{t("无法访问互联网时：下载指纹申请文件发给供应商，收到授权文件（.lic）后在上方导入。授权只对本机有效。")}</p>
            {s.fingerprintError ? (
              <Alert variant="destructive">
                <ShieldAlertIcon aria-hidden="true" />
                <AlertDescription>{s.fingerprintError}</AlertDescription>
              </Alert>
            ) : (
              <Field>
                <FieldLabel htmlFor="license-customer">{t("客户名称")}</FieldLabel>
                <div className="flex flex-col gap-2 sm:flex-row">
                  <Input id="license-customer" maxLength={100} placeholder={t("例如公司名称")} value={customer} onChange={(e) => setCustomer(e.target.value)} />
                  <Button variant="outline" className="shrink-0" disabled={!customer.trim() || downloading} onClick={() => void downloadRequest()}>
                    {downloading ? <Spinner /> : <DownloadIcon aria-hidden="true" />}
                    {t("下载指纹申请")}
                  </Button>
                </div>
                <FieldDescription className="font-mono text-xs break-all">{t("本机指纹：{fingerprint}", { fingerprint: s.fingerprint ?? "" })}</FieldDescription>
              </Field>
            )}
          </section>
        </>
      )}
    </div>
  )
}
