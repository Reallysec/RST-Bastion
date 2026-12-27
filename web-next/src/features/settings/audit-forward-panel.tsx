// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { useState } from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { SendIcon } from "lucide-react"
import { toast } from "sonner"

import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { Field, FieldDescription, FieldGroup, FieldLabel, FieldLegend, FieldSet } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Spinner } from "@/components/ui/spinner"
import { Switch } from "@/components/ui/switch"
import { Textarea } from "@/components/ui/textarea"
import { api } from "@/lib/api"
import { t, translateMessage } from "@/lib/i18n"

type Props = Record<string, string | boolean>
type Status = { enabled: boolean; pending: number; dropped: number; lastSuccess: string; lastError: string }

// 与后端 server/service/audit_forward.go、server/repository/audit_outbox.go 一致
const PROTOCOLS = [
  { value: "tls", label: "TLS", port: "6514", hint: t("加密传输，并校验服务器证书") },
  { value: "tcp", label: "TCP", port: "514", hint: t("内容不加密，只建议在可信内网使用") },
  { value: "udp", label: "UDP", port: "514", hint: t("UDP 可能丢失日志，内容不加密") },
]
const KINDS = [
  { value: "login", label: t("登录记录") },
  { value: "operation", label: t("操作日志") },
  { value: "session", label: t("会话开始与结束") },
  { value: "file", label: t("文件传输") },
  { value: "password", label: t("改密日志") },
  { value: "command", label: t("命令日志") },
  { value: "sql", label: t("SQL 日志") },
]
// 命令和 SQL 里可能有密码，默认不选
const DEFAULT_KINDS = ["login", "operation", "session", "file", "password"]

const errMsg = (e: unknown, fallback: string) => (e instanceof Error ? e.message : fallback)

export function AuditForwardPanel({ initial, canEdit }: { initial: Props; canEdit: boolean }) {
  const queryClient = useQueryClient()
  const text = (k: string) => String(initial[`audit-forward-${k}`] || "")
  // 通用设置页只把自己的开关转成布尔值，这里的开关是 "true" / "false"
  const [enabled, setEnabled] = useState(text("enable") === "true")
  const [host, setHost] = useState(text("host"))
  const [protocol, setProtocol] = useState(text("protocol") || "tls")
  const current = PROTOCOLS.find((p) => p.value === protocol) ?? PROTOCOLS[0]
  const [port, setPort] = useState(text("port"))
  const [ca, setCa] = useState(text("ca"))
  const [kinds, setKinds] = useState<string[]>(text("kinds") ? text("kinds").split(",") : DEFAULT_KINDS)

  const status = useQuery({
    queryKey: ["audit-forward", "status"],
    queryFn: () => api.get<Status>("/audit-forward/status"),
    refetchInterval: 5000,
  })
  const effectivePort = port.trim() || current.port

  const save = useMutation({
    mutationFn: () =>
      api.put<null>("/properties", {
        "audit-forward-enable": String(enabled),
        "audit-forward-host": host.trim(),
        "audit-forward-port": effectivePort,
        "audit-forward-protocol": protocol,
        "audit-forward-ca": ca.trim(),
        "audit-forward-kinds": kinds.join(","),
      }),
    onSuccess: () => {
      toast.success(t("已保存"))
      void queryClient.invalidateQueries({ queryKey: ["properties"] })
      void queryClient.invalidateQueries({ queryKey: ["audit-forward"] })
    },
    onError: (e) => toast.error(errMsg(e, t("保存失败"))),
  })
  const test = useMutation({
    mutationFn: () => api.post<null>("/audit-forward/test", { host: host.trim(), port: Number(effectivePort) || 0, protocol, ca: ca.trim() }),
    onSuccess: () => toast.success(t("测试日志已发出，请在日志服务器上确认是否收到")),
    onError: (e) => toast.error(errMsg(e, t("发送失败"))),
  })

  const s = status.data
  return (
    <form
      className="flex max-w-xl flex-col gap-6"
      onSubmit={(e) => {
        e.preventDefault()
        save.mutate()
      }}
    >
      <p className="text-muted-foreground text-sm">
        {t("把审计日志实时发送到日志服务器（Syslog，RFC 5424，正文为 JSON）。发送失败会自动重试，不影响登录和会话。")}
      </p>
      <FieldGroup className="gap-4">
        <Field orientation="horizontal" className="justify-between">
          <FieldLabel htmlFor="forward-enable">{t("开启日志外发")}</FieldLabel>
          <Switch id="forward-enable" checked={enabled} disabled={!canEdit} onCheckedChange={setEnabled} />
        </Field>
        <Field>
          <FieldLabel htmlFor="forward-protocol">{t("传输协议")}</FieldLabel>
          <Select value={protocol} disabled={!canEdit} onValueChange={setProtocol}>
            <SelectTrigger id="forward-protocol" className="w-full sm:w-64">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {PROTOCOLS.map((p) => (
                <SelectItem key={p.value} value={p.value}>
                  {p.label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          <FieldDescription>{current.hint}</FieldDescription>
        </Field>
        <Field>
          <FieldLabel htmlFor="forward-host">{t("日志服务器地址")}</FieldLabel>
          <Input id="forward-host" placeholder="syslog.example.com" disabled={!canEdit} value={host} onChange={(e) => setHost(e.target.value)} />
        </Field>
        <Field>
          <FieldLabel htmlFor="forward-port">{t("端口")}</FieldLabel>
          <Input
            id="forward-port"
            className="sm:w-64"
            inputMode="numeric"
            placeholder={current.port}
            disabled={!canEdit}
            value={port}
            onChange={(e) => setPort(e.target.value)}
          />
        </Field>
        {protocol === "tls" && (
          <Field>
            <FieldLabel htmlFor="forward-ca">{t("CA 证书")}</FieldLabel>
            <Textarea
              id="forward-ca"
              className="max-h-48 font-mono text-xs"
              rows={4}
              placeholder="-----BEGIN CERTIFICATE-----"
              disabled={!canEdit}
              value={ca}
              onChange={(e) => setCa(e.target.value)}
            />
            <FieldDescription>{t("日志服务器使用自签名或内部 CA 签发的证书时填写（PEM）；留空则使用系统信任的 CA")}</FieldDescription>
          </Field>
        )}
        <FieldSet>
          <FieldLegend variant="label">{t("要发送的日志")}</FieldLegend>
          <div className="grid gap-3 sm:grid-cols-2">
            {KINDS.map((k) => (
              <Field key={k.value} orientation="horizontal">
                <Checkbox
                  id={`forward-kind-${k.value}`}
                  checked={kinds.includes(k.value)}
                  disabled={!canEdit}
                  onCheckedChange={(v) => setKinds((p) => (v === true ? [...p, k.value] : p.filter((x) => x !== k.value)))}
                />
                <FieldLabel htmlFor={`forward-kind-${k.value}`} className="font-normal">
                  {k.label}
                </FieldLabel>
              </Field>
            ))}
          </div>
          {(kinds.includes("command") || kinds.includes("sql")) && (
            <FieldDescription className="text-warning-foreground">{t("命令和 SQL 会原样发送，其中可能包含密码等敏感内容")}</FieldDescription>
          )}
        </FieldSet>
      </FieldGroup>

      {s?.enabled && (
        <div className="flex flex-col gap-3 border-t pt-4 text-sm">
          <dl className="grid grid-cols-1 gap-3 sm:grid-cols-3">
            <div>
              <dt className="text-muted-foreground text-xs">{t("最近一次成功")}</dt>
              <dd className="tabular-nums">{s.lastSuccess.startsWith("0001") ? t("还没有发送过") : s.lastSuccess}</dd>
            </div>
            <div>
              <dt className="text-muted-foreground text-xs">{t("等待发送")}</dt>
              <dd className="tabular-nums">{s.pending}</dd>
            </div>
            <div>
              <dt className="text-muted-foreground text-xs">{t("已丢弃")}</dt>
              <dd className="tabular-nums">{s.dropped}</dd>
            </div>
          </dl>
          {s.lastError && <p className="text-destructive break-words">{t("最近的错误：{error}", { error: translateMessage(s.lastError) })}</p>}
          <p className="text-muted-foreground text-xs">{t("等待发送的日志超过 10 万条时，最早的会被丢弃；本系统里的原始日志不受影响")}</p>
        </div>
      )}

      {canEdit && (
        <div className="flex flex-wrap gap-2">
          <Button type="submit" disabled={save.isPending}>
            {save.isPending && <Spinner />}
            {t("保存")}
          </Button>
          <Button type="button" variant="outline" disabled={test.isPending || !host.trim()} onClick={() => test.mutate()}>
            {test.isPending ? <Spinner /> : <SendIcon aria-hidden="true" />}
            {t("发送测试")}
          </Button>
        </div>
      )}
    </form>
  )
}
