// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { BellIcon } from "lucide-react"
import { useState } from "react"
import { useNavigate } from "react-router"

import { Badge } from "@/components/reui/badge"
import { Button } from "@/components/ui/button"
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover"
import { ScrollArea } from "@/components/ui/scroll-area"
import { t, translateMessage } from "@/lib/i18n"
import { notificationApi, type Notification } from "./notification-api"

/** 顶栏铃铛：未读站内通知数（含待我审批的工单数），点开查看最近的通知 */
export function NotificationBell() {
  const queryClient = useQueryClient()
  const navigate = useNavigate()
  const [open, setOpen] = useState(false)
  const counts = useQuery({ queryKey: ["notifications", "unread"], queryFn: notificationApi.unread, refetchInterval: 20_000, retry: false })
  const list = useQuery({
    queryKey: ["notifications", "list"],
    queryFn: () => notificationApi.paging({ pageIndex: 1, pageSize: 20 }),
    enabled: open,
  })
  const read = useMutation({
    mutationFn: (ids: string[]) => notificationApi.read(ids),
    onSuccess: () => void queryClient.invalidateQueries({ queryKey: ["notifications"] }),
  })
  const unread = counts.data?.unread ?? 0
  const pending = counts.data?.pendingApprovals ?? 0

  const go = (n: Notification) => {
    if (!n.read) read.mutate([n.id])
    setOpen(false)
    if (n.link) void navigate(n.link)
  }

  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger asChild>
        <Button variant="ghost" size="icon-sm" className="relative" aria-label={t("通知（{count} 条未读）", { count: unread })} data-testid="notification-bell">
          <BellIcon aria-hidden="true" />
          {unread > 0 && (
            <span className="bg-destructive text-destructive-foreground absolute -end-0.5 -top-0.5 flex h-4 min-w-4 items-center justify-center rounded-full px-1 text-xs leading-none font-medium tabular-nums" data-testid="notification-unread">
              {unread > 99 ? "99+" : unread}
            </span>
          )}
        </Button>
      </PopoverTrigger>
      <PopoverContent align="end" className="w-80 p-0">
        <div className="flex items-center justify-between border-b px-3 py-2">
          <span className="text-sm font-medium">{t("通知")}</span>
          {unread > 0 && (
            <Button size="xs" variant="ghost" onClick={() => read.mutate([])}>
              {t("全部已读")}
            </Button>
          )}
        </div>
        {pending > 0 && (
          <button
            type="button"
            className="hover:bg-accent flex w-full items-center justify-between border-b px-3 py-2 text-start text-sm transition-colors"
            onClick={() => {
              setOpen(false)
              void navigate("/tickets/inbox")
            }}
          >
            {t("待我审批")}
            <Badge variant="warning-light" size="sm">
              {pending}
            </Badge>
          </button>
        )}
        <ScrollArea className="max-h-96">
          {(list.data?.items ?? []).length === 0 ? (
            <p className="text-muted-foreground p-6 text-center text-sm">{list.isLoading ? t("加载中") : t("没有通知")}</p>
          ) : (
            <ul className="flex flex-col divide-y" aria-label={t("通知")}>
              {list.data!.items.map((n) => (
                <li key={n.id}>
                  <button type="button" className="hover:bg-accent flex w-full flex-col gap-0.5 px-3 py-2 text-start transition-colors" data-read={n.read} onClick={() => go(n)}>
                    <span className="flex items-center gap-2 text-sm font-medium">
                      {!n.read && <span className="bg-primary size-1.5 shrink-0 rounded-full" aria-label={t("未读")} />}
                      {translateMessage(n.title)}
                    </span>
                    <span className="text-muted-foreground line-clamp-2 text-xs">{translateMessage(n.content)}</span>
                    <span className="text-muted-foreground text-xs tabular-nums">{n.created}</span>
                  </button>
                </li>
              ))}
            </ul>
          )}
        </ScrollArea>
      </PopoverContent>
    </Popover>
  )
}
