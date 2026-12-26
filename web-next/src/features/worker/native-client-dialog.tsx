// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { useEffect, useState } from "react"
import { useMutation, useQuery } from "@tanstack/react-query"
import { CheckIcon, CopyIcon, ExternalLinkIcon } from "lucide-react"
import { toast } from "sonner"

import { Badge } from "@/components/reui/badge"
import { Button } from "@/components/ui/button"
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { Field, FieldGroup, FieldLabel } from "@/components/ui/field"
import { InputGroup, InputGroupAddon, InputGroupButton, InputGroupInput } from "@/components/ui/input-group"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Spinner } from "@/components/ui/spinner"
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { assetAccountApi } from "@/features/assets/asset-api"
import { useMfaStatus, useStepUp } from "@/features/profile/mfa-section"
import { t, translateMessage } from "@/lib/i18n"
import { type NativeIssued, type NativeProtocol, nativeApi, nativeCommands } from "./native-api"

function CopyField({ id, label, value, secret }: { id: string; label: string; value: string; secret?: boolean }) {
  const [copied, setCopied] = useState(false)
  const copy = () =>
    void navigator.clipboard.writeText(value).then(
      () => {
        setCopied(true)
        window.setTimeout(() => setCopied(false), 1500)
      },
      () => toast.error(t("复制失败，请手动选择复制"))
    )
  return (
    <Field>
      <FieldLabel htmlFor={id}>{label}</FieldLabel>
      <InputGroup>
        <InputGroupInput
          id={id}
          readOnly
          value={value}
          className="font-mono text-xs"
          data-testid={id}
          autoComplete="off"
          spellCheck={false}
          {...(secret ? { "data-secret": "true" } : {})}
          onFocus={(e) => e.currentTarget.select()}
        />
        <InputGroupAddon align="inline-end">
          <InputGroupButton size="icon-xs" onClick={copy} aria-label={t("复制{label}", { label })} title={t("复制")}>
            {copied ? <CheckIcon aria-hidden="true" /> : <CopyIcon aria-hidden="true" />}
          </InputGroupButton>
        </InputGroupAddon>
      </InputGroup>
    </Field>
  )
}

function useCountdown(until: number) {
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    if (!until) return
    const timer = window.setInterval(() => setNow(Date.now()), 1000)
    return () => window.clearInterval(timer)
  }, [until])
  if (!until) return 0
  return Math.max(0, Math.floor((until - now) / 1000))
}

function Issued({ issued }: { issued: NativeIssued & { deadline: number } }) {
  const left = useCountdown(issued.deadline)
  const { link, commands } = nativeCommands(issued, window.location.hostname)
  const expired = left <= 0
  return (
    <FieldGroup className="gap-3">
      <div className="flex flex-wrap items-center gap-2 text-sm">
        <Badge variant={expired ? "destructive-light" : "success-light"} size="sm" data-testid="native-expiry">
          {expired ? t("已过期") : t("{m}:{s} 后过期", { m: Math.floor(left / 60), s: String(left % 60).padStart(2, "0") })}
        </Badge>
        <span className="text-muted-foreground text-xs">{t("最多 {n} 次连接", { n: issued.maxUses })}</span>
        <span className="text-muted-foreground font-mono text-xs">{issued.account}</span>
      </div>
      <div className="grid gap-3 sm:grid-cols-2">
        <CopyField id="native-username" label={t("用户名")} value={issued.username} />
        <CopyField id="native-secret" label={t("口令")} value={issued.secret} secret />
      </div>
      {commands.map((c) => (
        <CopyField key={c.id} id={`native-cmd-${c.id}`} label={c.label} value={c.text} />
      ))}
      <div>
        <Button variant="outline" size="sm" asChild>
          <a href={link} data-testid="native-open-link">
            <ExternalLinkIcon aria-hidden="true" />
            {t("用本机客户端打开")}
          </a>
        </Button>
      </div>
    </FieldGroup>
  )
}

/** 为 SSH 资产签发原生客户端连接令牌（用户名 + 口令，10 分钟内有效），并给出连接命令 */
export function NativeClientDialog({ asset, onOpenChange }: { asset: { id: string; name: string } | null; onOpenChange: (o: boolean) => void }) {
  const open = asset !== null
  const [protocol, setProtocol] = useState<NativeProtocol>("ssh")
  const [accountId, setAccountId] = useState<string | null>(null)
  const [issued, setIssued] = useState<(NativeIssued & { deadline: number }) | null>(null)
  const info = useQuery({ queryKey: ["native-client"], queryFn: nativeApi.info, enabled: open, staleTime: 60_000 })
  const accounts = useQuery({
    queryKey: ["account-options", asset?.id],
    queryFn: () => assetAccountApi.options(asset!.id),
    enabled: open,
    retry: false,
  })
  const options = accounts.data ?? []
  const chosen = accountId ?? options[0]?.id ?? ""
  // 与生成 API 令牌相同的二次验证：需要多因素认证时选择任一已登记方式（单点登录账号由身份提供方负责，服务端不要求）
  const mfa = useMfaStatus()
  const stepUp = useStepUp(mfa.data?.required ? (mfa.data.methods ?? []) : [])
  const needsSetup = Boolean(mfa.data?.needsSetup)

  const issue = useMutation({
    mutationFn: async () => nativeApi.issue(asset!.id, { accountId: chosen, protocol, mfa: await stepUp.resolve() }),
    onSuccess: (r) => setIssued({ ...r, deadline: Date.now() + r.expiresIn * 1000 }),
    onError: (e) => {
      toast.error(e instanceof Error ? translateMessage(e.message) : t("签发失败"))
    },
  })
  const revoke = useMutation({
    mutationFn: (name: string) => nativeApi.revoke(name),
    onSuccess: () => {
      setIssued(null)
      toast.success(t("连接令牌已作废"))
    },
  })

  const close = (o: boolean) => {
    if (!o) {
      setIssued(null)
      setAccountId(null)
      setProtocol("ssh")
    }
    onOpenChange(o)
  }
  const disabled = info.data && !info.data.enabled
  const ready = !disabled && !accounts.isLoading && options.length > 0 && !mfa.isLoading && !needsSetup && stepUp.ready

  return (
    <Dialog open={open} onOpenChange={close}>
      <DialogContent className="sm:max-w-lg" data-testid="native-client-dialog">
        <DialogHeader>
          <DialogTitle>{t("原生客户端")}</DialogTitle>
          <DialogDescription>{asset?.name}</DialogDescription>
        </DialogHeader>
        {issued ? (
          <Issued issued={issued} />
        ) : (
          <FieldGroup className="gap-4">
            <Tabs value={protocol} onValueChange={(v) => setProtocol(v as NativeProtocol)}>
              <TabsList aria-label={t("用途")}>
                <TabsTrigger value="ssh">{t("终端（SSH）")}</TabsTrigger>
                <TabsTrigger value="sftp">{t("文件（SFTP）")}</TabsTrigger>
              </TabsList>
            </Tabs>
            {options.length > 1 && (
              <Field>
                <FieldLabel htmlFor="native-account">{t("登录账号")}</FieldLabel>
                <Select value={chosen} onValueChange={setAccountId}>
                  <SelectTrigger id="native-account">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {options.map((o) => (
                      <SelectItem key={o.id || "default"} value={o.id}>
                        {translateMessage(o.name)} ({o.username})
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </Field>
            )}
            {accounts.isError && <p className="text-destructive text-sm">{translateMessage((accounts.error as Error).message)}</p>}
            {!accounts.isLoading && !accounts.isError && options.length === 0 && (
              <p className="text-destructive text-sm">{t("您在该资产上没有可用的账号")}</p>
            )}
            {disabled && <p className="text-destructive text-sm">{t("内置 SSH 服务未启用，不能使用原生客户端接入")}</p>}
            {needsSetup && <p className="text-destructive text-sm">{t("请先在个人中心登记多因素认证方式")}</p>}
            {stepUp.fields}
          </FieldGroup>
        )}
        <DialogFooter>
          {issued ? (
            <>
              <Button variant="outline" disabled={revoke.isPending} onClick={() => revoke.mutate(issued.username)}>
                {t("作废")}
              </Button>
              <Button onClick={() => close(false)}>{t("完成")}</Button>
            </>
          ) : (
            <>
              <Button variant="outline" onClick={() => close(false)}>
                {t("取消")}
              </Button>
              <Button disabled={!ready || issue.isPending} onClick={() => issue.mutate()} data-testid="native-issue">
                {issue.isPending && <Spinner />}
                {t("生成连接令牌")}
              </Button>
            </>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
