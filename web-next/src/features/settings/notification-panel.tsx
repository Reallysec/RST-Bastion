// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { useState } from "react"
import { useMutation, useQueryClient } from "@tanstack/react-query"
import { SendIcon } from "lucide-react"
import { toast } from "sonner"

import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { Field, FieldDescription, FieldGroup, FieldLabel, FieldSeparator } from "@/components/ui/field"
import { InputGroup, InputGroupAddon, InputGroupInput, InputGroupText } from "@/components/ui/input-group"
import { Input } from "@/components/ui/input"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Spinner } from "@/components/ui/spinner"
import { ee } from "@/ee-registry"
import { notificationApi } from "@/features/notifications/notification-api"
import { api } from "@/lib/api"
import { t } from "@/lib/i18n"

type Props = Record<string, string | boolean>

// 与后端 server/service/notification.go 的配置项一致
const EVENTS = [
  ...(ee.notifySettings?.events ?? []),
  { key: "command_alert", label: t("命令告警") },
  { key: "audit_forward", label: t("日志外发异常") },
]
const OPTIONS = ee.notifySettings?.options ?? []
const CHANNELS = [
  { key: "inapp", label: t("站内") },
  { key: "email", label: t("邮件") },
  { key: "webhook", label: "Webhook" },
]
const WEBHOOK_TYPES = [
  { value: "generic", label: t("通用 JSON") },
  { value: "wecom", label: t("企业微信群机器人") },
  { value: "dingtalk", label: t("钉钉群机器人") },
  { value: "feishu", label: t("飞书群机器人") },
]

const errMsg = (e: unknown, fallback: string) => (e instanceof Error ? e.message : fallback)

/** 事件未设置时只发站内通知；"-" 或空表示不发 */
function channelsOf(v: string | boolean | undefined) {
  if (v === undefined) return ["inapp"]
  return String(v).split(",").filter((c) => c && c !== "-")
}

export function NotificationPanel({ initial, canEdit }: { initial: Props; canEdit: boolean }) {
  const queryClient = useQueryClient()
  const [channels, setChannels] = useState<Record<string, string[]>>(() => Object.fromEntries(EVENTS.map((e) => [e.key, channelsOf(initial[`notify-${e.key}`])])))
  const [type, setType] = useState(String(initial["notify-webhook-type"] || "generic"))
  const [url, setUrl] = useState("")
  const [secret, setSecret] = useState("")
  const [options, setOptions] = useState<Record<string, string>>(() => Object.fromEntries(OPTIONS.map((o) => [o.key, String(initial[o.key] || "")])))
  const urlSet = initial["notify-webhook-urlSet"] === true
  const secretSet = initial["notify-webhook-secretSet"] === true

  const toggle = (event: string, channel: string, on: boolean) =>
    setChannels((p) => ({ ...p, [event]: on ? [...(p[event] ?? []), channel] : (p[event] ?? []).filter((c) => c !== channel) }))

  const save = useMutation({
    mutationFn: () => {
      const body: Record<string, string> = {
        "notify-webhook-type": type,
        "notify-webhook-url": url,
        "notify-webhook-secret": secret,
        ...options,
      }
      // 一个渠道都不选时存 "-"（空值），与“未设置时只发站内通知”区分
      for (const e of EVENTS) body[`notify-${e.key}`] = (channels[e.key] ?? []).join(",") || "-"
      return api.put<null>("/properties", body)
    },
    onSuccess: () => {
      toast.success(t("已保存"))
      setUrl("")
      setSecret("")
      void queryClient.invalidateQueries({ queryKey: ["properties"] })
    },
    onError: (e) => toast.error(errMsg(e, t("保存失败"))),
  })
  const test = useMutation({
    mutationFn: (channel: "email" | "webhook") => notificationApi.test(channel),
    onSuccess: () => toast.success(t("测试通知已发送")),
    onError: (e) => toast.error(errMsg(e, t("发送失败"))),
  })

  return (
    <form
      className="flex max-w-xl flex-col gap-6"
      onSubmit={(e) => {
        e.preventDefault()
        save.mutate()
      }}
    >
      <table className="w-full text-sm" aria-label={t("通知渠道")}>
        <thead>
          <tr className="text-muted-foreground text-xs">
            <th className="py-2 text-start font-normal">{t("事件")}</th>
            {CHANNELS.map((c) => (
              <th key={c.key} className="w-20 py-2 text-center font-normal">
                {c.label}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className="divide-y">
          {EVENTS.map((e) => (
            <tr key={e.key}>
              <td className="py-2">{e.label}</td>
              {CHANNELS.map((c) => (
                <td key={c.key} className="py-2 text-center">
                  <Checkbox
                    aria-label={`${e.label} - ${c.label}`}
                    checked={(channels[e.key] ?? []).includes(c.key)}
                    disabled={!canEdit}
                    onCheckedChange={(v) => toggle(e.key, c.key, v === true)}
                  />
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>

      <FieldSeparator />
      <FieldGroup className="gap-4">
        <Field>
          <FieldLabel htmlFor="notify-webhook-type">{t("Webhook 类型")}</FieldLabel>
          <Select value={type} disabled={!canEdit} onValueChange={setType}>
            <SelectTrigger id="notify-webhook-type" className="w-full sm:w-64">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {WEBHOOK_TYPES.map((w) => (
                <SelectItem key={w.value} value={w.value}>
                  {w.label}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </Field>
        <Field>
          <FieldLabel htmlFor="notify-webhook-url">{t("Webhook 地址")}</FieldLabel>
          <Input
            id="notify-webhook-url"
            type="password"
            autoComplete="off"
            placeholder={urlSet ? t("已设置，留空表示不修改") : "https://"}
            disabled={!canEdit}
            value={url}
            onChange={(e) => setUrl(e.target.value)}
          />
        </Field>
        <Field>
          <FieldLabel htmlFor="notify-webhook-secret">{t("签名密钥")}</FieldLabel>
          <Input
            id="notify-webhook-secret"
            type="password"
            autoComplete="new-password"
            placeholder={secretSet ? t("已设置，留空表示不修改") : t("可选")}
            disabled={!canEdit}
            value={secret}
            onChange={(e) => setSecret(e.target.value)}
          />
          {type === "generic" && <FieldDescription>{t("请求头 X-Bastion-Signature：sha256=HMAC-SHA256(密钥, 时间戳 + \".\" + 请求体)，时间戳在 X-Bastion-Timestamp")}</FieldDescription>}
        </Field>
      </FieldGroup>

      {OPTIONS.length > 0 && (
        <details className="group">
          <summary className="text-muted-foreground hover:text-foreground cursor-pointer text-sm transition-colors">{t("高级选项")}</summary>
          <FieldGroup className="mt-4 gap-4">
            {OPTIONS.map((o) => (
              <Field key={o.key}>
                <FieldLabel htmlFor={o.key}>{o.label}</FieldLabel>
                <InputGroup className="sm:w-64">
                  <InputGroupInput
                    id={o.key}
                    inputMode="numeric"
                    placeholder={o.placeholder}
                    disabled={!canEdit}
                    value={options[o.key]}
                    onChange={(e) => setOptions((p) => ({ ...p, [o.key]: e.target.value }))}
                  />
                  <InputGroupAddon align="inline-end">
                    <InputGroupText>{o.unit}</InputGroupText>
                  </InputGroupAddon>
                </InputGroup>
              </Field>
            ))}
          </FieldGroup>
        </details>
      )}

      {canEdit && (
        <div className="flex flex-wrap gap-2">
          <Button type="submit" disabled={save.isPending}>
            {save.isPending && <Spinner />}
            {t("保存")}
          </Button>
          <Button type="button" variant="outline" disabled={test.isPending} onClick={() => test.mutate("email")}>
            <SendIcon aria-hidden="true" />
            {t("测试邮件")}
          </Button>
          <Button type="button" variant="outline" disabled={test.isPending} onClick={() => test.mutate("webhook")}>
            <SendIcon aria-hidden="true" />
            {t("测试 Webhook")}
          </Button>
        </div>
      )}
    </form>
  )
}
