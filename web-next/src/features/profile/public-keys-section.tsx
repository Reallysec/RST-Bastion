// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { useState } from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { PlusIcon, Trash2Icon } from "lucide-react"
import { toast } from "sonner"

import { ConfirmDialog } from "@/components/confirm-dialog"
import { Button } from "@/components/ui/button"
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { Field, FieldError, FieldGroup, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { Spinner } from "@/components/ui/spinner"
import { Textarea } from "@/components/ui/textarea"
import type { MfaMethod } from "@/features/auth/types"
import { api } from "@/lib/api"
import { t } from "@/lib/i18n"

import { useStepUp } from "./mfa-section"

/** 后端 model.UserPublicKey */
export type PublicKey = {
  id: string
  name: string
  keyType: string
  fingerprint: string
  created: string
  lastUsed: string | null
}

const KEY = ["account", "public-keys"]
const errMsg = (e: unknown, fallback: string) => (e instanceof Error ? e.message : fallback)

/** 添加公钥需要再次验证身份：有登录密码的账号输入密码（需要多因素认证时还要第二因素，与生成 API 令牌相同），单点登录账号由服务端检查最近登录时间 */
type Reauth = { password: boolean; methods: MfaMethod[] }

function AddKeyDialog({ reauth, onOpenChange }: { reauth: Reauth; onOpenChange: (o: boolean) => void }) {
  const queryClient = useQueryClient()
  const [name, setName] = useState("")
  const [publicKey, setPublicKey] = useState("")
  const [password, setPassword] = useState("")
  const stepUp = useStepUp(reauth.password ? reauth.methods : [])
  const ready = publicKey.trim() !== "" && (!reauth.password || password !== "") && stepUp.ready
  const add = useMutation({
    mutationFn: async () => api.post<PublicKey>("/account/public-keys", { name, publicKey, password, mfa: await stepUp.resolve() }),
    onSuccess: () => {
      toast.success(t("公钥已添加"))
      void queryClient.invalidateQueries({ queryKey: KEY })
      onOpenChange(false)
    },
  })
  return (
    <Dialog open onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-lg">
        <form
          className="flex flex-col gap-6"
          onSubmit={(e) => {
            e.preventDefault()
            add.mutate()
          }}
        >
          <DialogHeader>
            <DialogTitle>{t("添加公钥")}</DialogTitle>
          </DialogHeader>
          <FieldGroup>
            <Field>
              <FieldLabel htmlFor="pk-key">{t("公钥")}</FieldLabel>
              <Textarea
                id="pk-key"
                rows={5}
                className="font-mono text-xs"
                placeholder="ssh-ed25519 AAAA… user@host"
                value={publicKey}
                onChange={(e) => setPublicKey(e.target.value)}
                required
              />
            </Field>
            <Field>
              <FieldLabel htmlFor="pk-name">{t("名称")}</FieldLabel>
              <Input id="pk-name" value={name} placeholder={t("为空时使用公钥注释")} onChange={(e) => setName(e.target.value)} />
            </Field>
            {reauth.password && (
              <Field>
                <FieldLabel htmlFor="pk-password">{t("登录密码")}</FieldLabel>
                <Input id="pk-password" type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} />
              </Field>
            )}
            {stepUp.fields}
            {add.error && <FieldError>{errMsg(add.error, t("添加失败"))}</FieldError>}
          </FieldGroup>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
              {t("取消")}
            </Button>
            <Button type="submit" disabled={add.isPending || !ready}>
              {add.isPending && <Spinner />}
              {t("添加")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

/** 公钥列表与删除确认；个人中心与管理员的用户公钥共用 */
export function PublicKeyList({ queryKey, path, emptyText }: { queryKey: readonly unknown[]; path: string; emptyText: string }) {
  const queryClient = useQueryClient()
  const [deleting, setDeleting] = useState<PublicKey | null>(null)
  const keys = useQuery({ queryKey, queryFn: () => api.get<PublicKey[]>(path) })
  const del = useMutation({
    mutationFn: (k: PublicKey) => api.del<null>(`${path}/${encodeURIComponent(k.id)}`),
    onSuccess: () => {
      toast.success(t("公钥已删除"))
      setDeleting(null)
      void queryClient.invalidateQueries({ queryKey })
    },
    onError: (e) => toast.error(errMsg(e, t("删除失败"))),
  })
  return (
    <>
      {keys.isLoading ? (
        <Spinner />
      ) : keys.data && keys.data.length > 0 ? (
        <ul className="divide-y rounded-md border" aria-label={t("SSH 公钥")}>
          {keys.data.map((k) => (
            <li key={k.id} className="flex items-center gap-3 px-3 py-2" data-testid="public-key-item">
              <div className="flex min-w-0 flex-1 flex-col gap-0.5">
                <span className="truncate text-sm">{k.name || k.keyType}</span>
                <code className="text-muted-foreground truncate font-mono text-xs">{k.fingerprint}</code>
                <span className="text-muted-foreground text-xs">
                  {k.lastUsed ? t("添加于 {created}，最近使用 {used}", { created: k.created, used: k.lastUsed }) : t("添加于 {created}，从未使用", { created: k.created })}
                </span>
              </div>
              <Button size="icon" variant="ghost" aria-label={t("删除公钥 {name}", { name: k.name || k.fingerprint })} onClick={() => setDeleting(k)}>
                <Trash2Icon aria-hidden="true" />
              </Button>
            </li>
          ))}
        </ul>
      ) : (
        <p className="text-muted-foreground text-sm">{emptyText}</p>
      )}
      <ConfirmDialog
        open={deleting !== null}
        onOpenChange={(o) => !o && setDeleting(null)}
        title={t("删除公钥")}
        description={t("删除后不能再用这把公钥登录内置 SSH。")}
        confirmText={t("删除")}
        pending={del.isPending}
        onConfirm={() => deleting && del.mutate(deleting)}
      />
    </>
  )
}

/** 内置 SSH 服务的公钥登录：用户自己登记的公钥 */
export function PublicKeysSection({ reauth }: { reauth: Reauth }) {
  const [adding, setAdding] = useState(false)
  return (
    <div className="flex max-w-xl flex-col gap-3">
      <PublicKeyList queryKey={KEY} path="/account/public-keys" emptyText={t("还没有公钥。")} />
      <div>
        <Button variant="outline" onClick={() => setAdding(true)}>
          <PlusIcon aria-hidden="true" />
          {t("添加公钥")}
        </Button>
      </div>
      {adding && <AddKeyDialog reauth={reauth} onOpenChange={setAdding} />}
    </div>
  )
}
