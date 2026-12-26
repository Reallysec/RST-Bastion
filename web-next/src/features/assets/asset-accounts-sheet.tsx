// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { useState } from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { KeyRoundIcon, PencilIcon, PlusIcon, Trash2Icon } from "lucide-react"
import { toast } from "sonner"

import { ConfirmDialog } from "@/components/confirm-dialog"
import { Badge } from "@/components/reui/badge"
import { Button } from "@/components/ui/button"
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { Field, FieldDescription, FieldGroup, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet"
import { Skeleton } from "@/components/ui/skeleton"
import { Spinner } from "@/components/ui/spinner"
import { Switch } from "@/components/ui/switch"
import { Textarea } from "@/components/ui/textarea"
import { ee } from "@/ee-registry"
import { useAuth } from "@/features/auth/auth-context"
import { t } from "@/lib/i18n"
import { blank, type AccountType, type AssetRow, assetAccountApi, assetApi, type AssetAccount, type AssetAccountInput } from "./asset-api"

const TYPE_LABEL: Record<AccountType, string> = { custom: t("密码"), "private-key": t("密钥"), credential: t("授权凭证") }

// 后端返回零值时间表示从未执行
const blankTime = (v?: string) => (v && !v.startsWith("0001") ? v : "")

/** 最近一次推送、改密的结果 */
function AutomationState({ account: a }: { account: AssetAccount }) {
  const parts: { label: string; ok: boolean; at: string }[] = []
  if (a.pushStatus) parts.push({ label: t("推送"), ok: a.pushStatus === "success", at: blankTime(a.pushedAt) })
  if (a.rotateStatus) parts.push({ label: t("改密"), ok: a.rotateStatus === "success", at: blankTime(a.rotatedAt) })
  if (parts.length === 0) return null
  return (
    <span className="text-muted-foreground flex flex-wrap gap-x-3 text-xs">
      {parts.map((p) => (
        <span key={p.label} data-status={p.ok ? "success" : "failed"} className={p.ok ? undefined : "text-destructive"}>
          {p.ok ? t("{action}成功", { action: p.label }) : t("{action}失败", { action: p.label })}
          {p.at && ` · ${p.at}`}
        </span>
      ))}
    </span>
  )
}

function AccountDialog({ asset, account, onOpenChange }: { asset: AssetRow; account: AssetAccount | null; onOpenChange: (o: boolean) => void }) {
  const queryClient = useQueryClient()
  const editing = account !== null
  const [form, setForm] = useState<AssetAccountInput>({
    name: account?.name ?? "",
    accountType: (account?.accountType as AccountType) ?? "custom",
    username: blank(account?.username),
    password: "",
    privateKey: "",
    passphrase: "",
    credentialId: account?.credentialId ?? "",
    description: blank(account?.description),
    privileged: account?.privileged ?? false,
  })
  const set = <K extends keyof AssetAccountInput>(k: K, v: AssetAccountInput[K]) => setForm((f) => ({ ...f, [k]: v }))
  const credentials = useQuery({ queryKey: ["credentials", "all"], queryFn: assetApi.credentials, enabled: form.accountType === "credential" })
  const sameType = editing && account?.accountType === form.accountType

  const save = useMutation({
    mutationFn: () => (editing ? assetAccountApi.update(asset.id, account.id, form) : assetAccountApi.create(asset.id, form)),
    onSuccess: () => {
      toast.success(editing ? t("账号已更新") : t("账号已添加"))
      void queryClient.invalidateQueries({ queryKey: ["asset-accounts", asset.id] })
      onOpenChange(false)
    },
    onError: (e) => toast.error(e instanceof Error ? e.message : t("保存失败")),
  })
  const ready = form.accountType === "credential" ? form.credentialId !== "" : form.username.trim() !== ""

  return (
    <Dialog open onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>{editing ? t("编辑账号") : t("添加账号")}</DialogTitle>
          <DialogDescription>{t("「{name}」上的登录账号。用户接入时可在已授权的账号中选择。", { name: asset.name })}</DialogDescription>
        </DialogHeader>
        <form
          id="asset-account-form"
          onSubmit={(e) => {
            e.preventDefault()
            if (ready) save.mutate()
          }}
        >
          <FieldGroup className="gap-4">
            <Field>
              <FieldLabel htmlFor="acc-name">{t("名称")}</FieldLabel>
              <Input id="acc-name" value={form.name} placeholder={t("留空时使用用户名")} onChange={(e) => set("name", e.target.value)} />
            </Field>
            <Field>
              <FieldLabel htmlFor="acc-type">{t("认证方式")}</FieldLabel>
              <Select value={form.accountType} onValueChange={(v) => setForm((f) => ({ ...f, accountType: v as AccountType, privileged: v === "credential" ? false : f.privileged }))}>
                <SelectTrigger id="acc-type" className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="custom">{t("密码")}</SelectItem>
                  <SelectItem value="private-key">{t("密钥")}</SelectItem>
                  <SelectItem value="credential">{t("授权凭证")}</SelectItem>
                </SelectContent>
              </Select>
            </Field>
            {form.accountType === "credential" ? (
              <Field>
                <FieldLabel htmlFor="acc-cred">{t("授权凭证")}</FieldLabel>
                <Select value={form.credentialId || undefined} onValueChange={(v) => set("credentialId", v)}>
                  <SelectTrigger id="acc-cred" className="w-full">
                    <SelectValue placeholder={credentials.isLoading ? t("加载中…") : t("选择授权凭证")} />
                  </SelectTrigger>
                  <SelectContent>
                    {(credentials.data ?? []).map((c) => (
                      <SelectItem key={c.id} value={c.id}>
                        {c.name}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                <FieldDescription>{t("只有凭证的创建者或超级管理员可以绑定。")}</FieldDescription>
              </Field>
            ) : (
              <>
                <Field>
                  <FieldLabel htmlFor="acc-user">{t("用户名")}</FieldLabel>
                  <Input id="acc-user" autoComplete="off" value={form.username} onChange={(e) => set("username", e.target.value)} />
                </Field>
                {form.accountType === "custom" ? (
                  <Field>
                    <FieldLabel htmlFor="acc-pass">{t("密码")}</FieldLabel>
                    <Input
                      id="acc-pass"
                      type="password"
                      autoComplete="new-password"
                      placeholder={sameType && account?.passwordSet ? t("已设置，留空表示不修改") : undefined}
                      value={form.password}
                      onChange={(e) => set("password", e.target.value)}
                    />
                  </Field>
                ) : (
                  <>
                    <Field>
                      <FieldLabel htmlFor="acc-key">{t("私钥")}</FieldLabel>
                      <Textarea
                        id="acc-key"
                        className="h-28 font-mono text-xs"
                        spellCheck={false}
                        placeholder={sameType && account?.privateKeySet ? t("已设置，留空表示不修改") : "-----BEGIN OPENSSH PRIVATE KEY-----"}
                        value={form.privateKey}
                        onChange={(e) => set("privateKey", e.target.value)}
                      />
                    </Field>
                    <Field>
                      <FieldLabel htmlFor="acc-phrase">{t("私钥口令")}</FieldLabel>
                      <Input id="acc-phrase" type="password" autoComplete="new-password" placeholder={t("没有可不填")} value={form.passphrase} onChange={(e) => set("passphrase", e.target.value)} />
                    </Field>
                  </>
                )}
              </>
            )}
            {/* 特权账号只用于企业版的账号自动化 */}
            {ee.AssetAccountMenu && form.accountType !== "credential" && (
              <Field orientation="horizontal">
                <Switch id="acc-privileged" checked={form.privileged} onCheckedChange={(v) => set("privileged", v)} />
                <FieldLabel htmlFor="acc-privileged" className="font-normal">
                  {t("特权账号（用于推送、改密和发现）")}
                </FieldLabel>
              </Field>
            )}
            <Field>
              <FieldLabel htmlFor="acc-desc">{t("备注")}</FieldLabel>
              <Input id="acc-desc" value={form.description} onChange={(e) => set("description", e.target.value)} />
            </Field>
          </FieldGroup>
        </form>
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            {t("取消")}
          </Button>
          <Button type="submit" form="asset-account-form" disabled={!ready || save.isPending}>
            {save.isPending && <Spinner />}
            {t("保存")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

/** 资产账号：资产本身的账号是默认账号，这里管理额外的账号（如 root 与普通运维账号） */
export function AssetAccountsSheet({ asset, onOpenChange }: { asset: AssetRow | null; onOpenChange: (o: boolean) => void }) {
  const queryClient = useQueryClient()
  const { can } = useAuth()
  const [editing, setEditing] = useState<AssetAccount | "new" | null>(null)
  const [pendingDelete, setPendingDelete] = useState<AssetAccount | null>(null)
  const accounts = useQuery({
    queryKey: ["asset-accounts", asset?.id],
    queryFn: () => assetAccountApi.list(asset!.id),
    enabled: asset !== null,
  })
  const remove = useMutation({
    mutationFn: (a: AssetAccount) => assetAccountApi.remove(asset!.id, a.id),
    onSuccess: () => {
      toast.success(t("账号已删除"))
      setPendingDelete(null)
      void queryClient.invalidateQueries({ queryKey: ["asset-accounts", asset?.id] })
    },
    onError: (e) => toast.error(e instanceof Error ? e.message : t("删除失败")),
  })

  return (
    <Sheet open={asset !== null} onOpenChange={onOpenChange}>
      <SheetContent className="w-full gap-0 sm:max-w-xl">
        <SheetHeader>
          <SheetTitle>{t("「{name}」的账号", { name: asset?.name ?? "" })}</SheetTitle>
          <SheetDescription>
            {t("资产表单里填写的是默认账号。在这里添加其他登录账号后，接入时可以选择用哪个账号登录；授权时可按用户名限定可用的账号。")}
          </SheetDescription>
        </SheetHeader>
        <div className="flex min-h-0 flex-1 flex-col gap-3 overflow-y-auto px-4 pb-4">
          {can("asset-account") && (
            <Button variant="outline" className="self-start" onClick={() => setEditing("new")}>
              <PlusIcon aria-hidden="true" />
              {t("添加账号")}
            </Button>
          )}
          {accounts.isLoading ? (
            <Skeleton className="h-16 w-full" />
          ) : (accounts.data ?? []).length === 0 ? (
            <p className="text-muted-foreground text-sm">{t("还没有其他账号，接入时使用默认账号。")}</p>
          ) : (
            <ul className="divide-border flex flex-col divide-y rounded-md border">
              {(accounts.data ?? []).map((a) => (
                <li key={a.id} className="flex items-center gap-3 px-3 py-2.5">
                  <KeyRoundIcon className="text-muted-foreground size-4 shrink-0" aria-hidden="true" />
                  <div className="flex min-w-0 flex-1 flex-col gap-0.5">
                    <span className="truncate text-sm font-medium">{a.name}</span>
                    <span className="text-muted-foreground truncate text-xs">
                      {a.accountType === "credential" ? t("使用授权凭证") : blank(a.username)}
                      {blank(a.description) && ` · ${blank(a.description)}`}
                    </span>
                    <AutomationState account={a} />
                  </div>
                  {a.privileged && (
                    <Badge variant="warning-light" size="sm">
                      {t("特权")}
                    </Badge>
                  )}
                  {a.source === "template" && (
                    <Badge variant="outline" size="sm">
                      {t("模板")}
                    </Badge>
                  )}
                  {a.unmanaged && (
                    <Badge variant="outline" size="sm">
                      {t("未托管")}
                    </Badge>
                  )}
                  <Badge variant="secondary" size="sm">
                    {TYPE_LABEL[a.accountType as AccountType] ?? a.accountType}
                  </Badge>
                  {can("asset-account") && (
                    <div className="flex gap-1">
                      {asset && ee.AssetAccountMenu && <ee.AssetAccountMenu assetId={asset.id} account={a} />}
                      <Button size="icon-sm" variant="ghost" aria-label={t("编辑 {name}", { name: a.name })} onClick={() => setEditing(a)}>
                        <PencilIcon aria-hidden="true" />
                      </Button>
                      <Button size="icon-sm" variant="ghost" aria-label={t("删除 {name}", { name: a.name })} onClick={() => setPendingDelete(a)}>
                        <Trash2Icon aria-hidden="true" />
                      </Button>
                    </div>
                  )}
                </li>
              ))}
            </ul>
          )}
        </div>
        {asset && editing && (
          <AccountDialog
            key={editing === "new" ? "new" : editing.id}
            asset={asset}
            account={editing === "new" ? null : editing}
            onOpenChange={(o) => !o && setEditing(null)}
          />
        )}
        <ConfirmDialog
          open={pendingDelete !== null}
          onOpenChange={(o) => !o && setPendingDelete(null)}
          title={t("删除账号")}
          description={t("确定删除账号「{name}」？已在线的会话不受影响。", { name: pendingDelete?.name ?? "" })}
          confirmText={t("删除")}
          pending={remove.isPending}
          onConfirm={() => pendingDelete && remove.mutate(pendingDelete)}
        />
      </SheetContent>
    </Sheet>
  )
}
