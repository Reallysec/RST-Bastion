// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { AlertCircleIcon, UnlinkIcon } from "lucide-react"
import { toast } from "sonner"

import { Alert, AlertDescription } from "@/components/reui/alert"
import { Badge } from "@/components/reui/badge"
import { Button } from "@/components/ui/button"
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty"
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet"
import { Skeleton } from "@/components/ui/skeleton"
import { api, type Page } from "@/lib/api"
import { t } from "@/lib/i18n"

type Policy = {
  id: string
  name: string
  ipGroup: string
  priority: number
  enabled: boolean
  rule: string
}

/** 用户已绑定的登录策略；绑定在「登录策略」页面完成，这里可以查看和解绑 */
export function UserLoginPoliciesSheet({
  user,
  canUnbind,
  onOpenChange,
}: {
  user: { id: string; nickname: string }
  canUnbind: boolean
  onOpenChange: (open: boolean) => void
}) {
  const queryClient = useQueryClient()
  const key = ["login-policies", "user", user.id]
  // 每个用户绑定的策略很少，一次取完按优先级（数字小的在前）展示
  const policies = useQuery({
    queryKey: key,
    queryFn: () =>
      api.get<Page<Policy>>("/login-policies/paging", {
        pageIndex: 1,
        pageSize: 100,
        userId: user.id,
      }),
  })
  const unbind = useMutation({
    mutationFn: (policy: Policy) =>
      api.post<string>(`/login-policies/${encodeURIComponent(policy.id)}/unbind`, [{ userId: user.id }]),
    onSuccess: (_, policy) => {
      toast.success(t("已解绑「{name}」", { name: policy.name }))
      void queryClient.invalidateQueries({ queryKey: ["login-policies"] })
    },
    onError: (e) => toast.error(e instanceof Error ? e.message : t("解绑失败")),
  })
  const items = policies.data?.items ?? []

  return (
    <Sheet open onOpenChange={onOpenChange}>
      <SheetContent className="w-full gap-0 sm:max-w-lg">
        <SheetHeader>
          <SheetTitle>{t("{name} 的登录策略", { name: user.nickname })}</SheetTitle>
          <SheetDescription>{t("多条策略按优先级匹配（数字越小越优先），都不命中时允许登录。")}</SheetDescription>
        </SheetHeader>
        <div className="flex min-h-0 flex-1 flex-col gap-2 overflow-y-auto px-4 pb-4">
          {policies.error ? (
            <Alert variant="destructive">
              <AlertCircleIcon aria-hidden="true" />
              <AlertDescription>{policies.error instanceof Error ? policies.error.message : t("加载失败")}</AlertDescription>
            </Alert>
          ) : policies.isLoading ? (
            Array.from({ length: 3 }, (_, i) => <Skeleton key={i} className="h-16 w-full" />)
          ) : items.length === 0 ? (
            <Empty>
              <EmptyHeader>
                <EmptyTitle>{t("没有绑定登录策略")}</EmptyTitle>
                <EmptyDescription>{t("可以在「登录策略」页面把策略绑定给该用户。")}</EmptyDescription>
              </EmptyHeader>
            </Empty>
          ) : (
            <ul className="flex flex-col divide-y rounded-lg border">
              {[...items]
                .sort((a, b) => a.priority - b.priority)
                .map((p) => (
                  <li key={p.id} className="flex items-center gap-3 px-3 py-2.5">
                    <div className="flex min-w-0 flex-1 flex-col gap-1">
                      <div className="flex items-center gap-2">
                        <span className="truncate text-sm font-medium">{p.name}</span>
                        <Badge variant={p.rule === "allow" ? "success-light" : "destructive-light"} size="sm">
                          {p.rule === "allow" ? t("允许") : t("拒绝")}
                        </Badge>
                        {!p.enabled && (
                          <Badge variant="secondary" size="sm">
                            {t("已停用")}
                          </Badge>
                        )}
                      </div>
                      <span className="text-muted-foreground truncate text-xs">
                        {t("优先级 {priority} · IP {ip}", { priority: p.priority, ip: p.ipGroup || "—" })}
                      </span>
                    </div>
                    {canUnbind && (
                      <Button
                        size="sm"
                        variant="ghost"
                        disabled={unbind.isPending}
                        onClick={() => unbind.mutate(p)}
                        aria-label={t("解绑 {name}", { name: p.name })}
                      >
                        <UnlinkIcon aria-hidden="true" />
                        {t("解绑")}
                      </Button>
                    )}
                  </li>
                ))}
            </ul>
          )}
        </div>
      </SheetContent>
    </Sheet>
  )
}
