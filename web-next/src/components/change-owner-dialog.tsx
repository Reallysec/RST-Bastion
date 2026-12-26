// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { useState } from "react"
import { useMutation, useQuery } from "@tanstack/react-query"
import { toast } from "sonner"

import { Button } from "@/components/ui/button"
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { Field, FieldLabel } from "@/components/ui/field"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Spinner } from "@/components/ui/spinner"
import { api, request } from "@/lib/api"
import { t } from "@/lib/i18n"

export type OwnedItem = { id: string; name: string; owner: string }

/** 更换资产或指令的所有者：POST /{resource}/:id/change-owner?owner= */
export function ChangeOwnerDialog({
  resource,
  item,
  onOpenChange,
  onChanged,
}: {
  resource: "assets" | "commands"
  item: OwnedItem
  onOpenChange: (open: boolean) => void
  onChanged: () => void
}) {
  const [owner, setOwner] = useState(item.owner)
  const users = useQuery({
    queryKey: ["users", "all"],
    queryFn: () => api.get<{ id: string; nickname: string }[]>("/users"),
  })
  const save = useMutation({
    mutationFn: () => request<string>("POST", `/${resource}/${encodeURIComponent(item.id)}/change-owner`, { query: { owner } }),
    onSuccess: () => {
      toast.success(t("所有者已更换"))
      onChanged()
      onOpenChange(false)
    },
    onError: (e) => toast.error(e instanceof Error ? e.message : t("更换失败")),
  })

  return (
    <Dialog open onOpenChange={onOpenChange}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{t("更换所有者")}</DialogTitle>
          <DialogDescription>{t("更换「{name}」的归属用户，不影响已有的授权关系。", { name: item.name })}</DialogDescription>
        </DialogHeader>
        <Field>
          <FieldLabel htmlFor="change-owner">{t("新所有者")}</FieldLabel>
          <Select value={owner} onValueChange={setOwner} disabled={users.isLoading}>
            <SelectTrigger id="change-owner">
              <SelectValue placeholder={users.isLoading ? t("加载中…") : t("选择用户")} />
            </SelectTrigger>
            <SelectContent>
              {(users.data ?? []).map((u) => (
                <SelectItem key={u.id} value={u.id}>
                  {u.nickname}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </Field>
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            {t("取消")}
          </Button>
          <Button disabled={!owner || owner === item.owner || save.isPending} onClick={() => save.mutate()}>
            {save.isPending && <Spinner />}
            {t("确定")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
