// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { useMemo, useState } from "react"
import { useQuery } from "@tanstack/react-query"
import { type ColumnDef, useTable } from "@tanstack/react-table"
import { AlertCircleIcon, ListIcon } from "lucide-react"

import { GridPanel } from "@/components/grid-panel"
import { PageHeader } from "@/components/page-header"
import { SearchInput } from "@/components/search-input"
import { Alert, AlertDescription } from "@/components/reui/alert"
import { Badge } from "@/components/reui/badge"
import { dataGridFeatures, type DataGridFeatures } from "@/components/reui/data-grid/data-grid"
import { Button } from "@/components/ui/button"
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty"
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet"
import { Skeleton } from "@/components/ui/skeleton"
import { useAuth } from "@/features/auth/auth-context"
import { api, type Page } from "@/lib/api"
import { useDebouncedValue } from "@/lib/use-debounced-value"
import { useServerGrid } from "@/lib/use-server-grid"
import { t } from "@/lib/i18n"

type SessionCommand = {
  id: string
  sessionId: string
  userId: string
  userName: string
  assetId: string
  assetName: string
  /** 登录资产使用的账号 */
  username: string
  clientIp: string
  command: string
  /** 被命令过滤拦截、未执行 */
  blocked: boolean
  /** 复核与告警的结果：alert / approved / rejected / timeout / canceled */
  review?: string
  created: string
}

const commandApi = {
  paging: (q: Record<string, string | number | undefined>, signal?: AbortSignal) =>
    api.get<Page<SessionCommand>>("/session-commands/paging", q, signal),
  bySession: (sessionId: string, q: Record<string, string | number | undefined>, signal?: AbortSignal) =>
    api.get<Page<SessionCommand>>(`/sessions/${encodeURIComponent(sessionId)}/commands/paging`, q, signal),
}

const REVIEW_BADGE: Record<string, { label: string; variant: "warning-light" | "success-light" | "destructive-light" | "secondary" }> = {
  alert: { label: t("告警"), variant: "warning-light" },
  approved: { label: t("复核通过"), variant: "success-light" },
  rejected: { label: t("复核驳回"), variant: "destructive-light" },
  timeout: { label: t("复核超时"), variant: "destructive-light" },
  canceled: { label: t("复核取消"), variant: "secondary" },
}

function CommandText({ value, blocked, review }: { value: string; blocked?: boolean; review?: string }) {
  const badge = review ? REVIEW_BADGE[review] : undefined
  return (
    <span className="flex min-w-0 items-baseline gap-2">
      {badge ? (
        <Badge variant={badge.variant} size="sm" className="shrink-0">
          {badge.label}
        </Badge>
      ) : (
        blocked && (
          <Badge variant="destructive-light" size="sm" className="shrink-0">
            {t("已拦截")}
          </Badge>
        )
      )}
      <code className="font-mono text-xs break-all whitespace-pre-wrap">{value}</code>
    </span>
  )
}

/** SSH 会话中执行的命令（网页终端与 SSH 接入都会记录） */
export function CommandLogsPage() {
  const { can } = useAuth()
  const [input, setInput] = useState("")
  const keyword = useDebouncedValue(input, 300)
  const [session, setSession] = useState<SessionCommand | null>(null)

  const grid = useServerGrid<SessionCommand>({
    key: ["session-commands", keyword],
    fetch: (p, signal) =>
      commandApi.paging({ pageIndex: p.pageIndex, pageSize: p.pageSize, keyword: keyword || undefined }, signal),
  })
  const canSession = can("offline-session-command")

  const columns = useMemo<ColumnDef<DataGridFeatures, SessionCommand>[]>(
    () => [
      {
        accessorKey: "created",
        id: "created",
        header: t("时间"),
        cell: ({ row }) => <span className="text-muted-foreground text-xs tabular-nums">{row.original.created}</span>,
        size: 160,
      },
      {
        id: "user",
        header: t("用户"),
        cell: ({ row }) => (
          <div className="flex min-w-0 flex-col gap-0.5">
            <span className="truncate">{row.original.userName || t("已删除的用户")}</span>
            <span className="text-muted-foreground font-mono text-xs">{row.original.clientIp}</span>
          </div>
        ),
        size: 150,
      },
      {
        id: "asset",
        header: t("资产"),
        cell: ({ row }) => (
          <div className="flex min-w-0 flex-col gap-0.5">
            <span className="truncate">{row.original.assetName || t("已删除的资产")}</span>
            <span className="text-muted-foreground font-mono text-xs">{row.original.username}</span>
          </div>
        ),
        size: 170,
      },
      {
        accessorKey: "command",
        id: "command",
        header: t("命令"),
        cell: ({ row }) => <CommandText value={row.original.command} blocked={row.original.blocked} review={row.original.review} />,
        size: 420,
      },
      {
        id: "actions",
        header: () => <span className="sr-only">{t("操作")}</span>,
        cell: ({ row }) =>
          canSession && (
            <div className="flex justify-end">
              <Button size="sm" variant="ghost" onClick={() => setSession(row.original)}>
                <ListIcon aria-hidden="true" />
                {t("本会话")}
              </Button>
            </div>
          ),
        size: 100,
      },
    ],
    [canSession],
  )
  const table = useTable({
    features: dataGridFeatures,
    columns,
    data: grid.rows,
    getRowId: (r: SessionCommand) => r.id,
    ...grid.tableOptions,
  })

  return (
    <div className="flex flex-col gap-6">
      <PageHeader title={t("命令日志")} description={t("SSH 会话中执行的命令，随会话一起保留和删除")} />
      <GridPanel
        table={table}
        total={grid.total}
        isLoading={grid.isLoading}
        error={grid.query.error}
        onRetry={() => void grid.query.refetch()}
        emptyMessage={keyword ? t("没有匹配的命令") : t("还没有命令记录")}
        toolbar={
          <SearchInput
            value={input}
            onChange={(v) => {
              setInput(v)
              grid.resetPage()
            }}
            placeholder={t("搜索命令")}
          />
        }
      />
      {session && (
        <SessionCommandsSheet
          session={{
            id: session.sessionId,
            title: `${session.userName || t("已删除的用户")} → ${session.assetName || t("已删除的资产")}`,
          }}
          onOpenChange={(o) => !o && setSession(null)}
        />
      )}
    </div>
  )
}

const SHEET_LIMIT = 500

/** 单个会话按时间顺序执行的命令 */
export function SessionCommandsSheet({
  session,
  onOpenChange,
}: {
  session: { id: string; title: string }
  onOpenChange: (open: boolean) => void
}) {
  const commands = useQuery({
    queryKey: ["session-commands", "session", session.id],
    queryFn: ({ signal }) => commandApi.bySession(session.id, { pageIndex: 1, pageSize: SHEET_LIMIT, order: "ascend" }, signal),
  })
  const items = commands.data?.items ?? []
  const total = commands.data?.total ?? 0
  // 共享会话里加入者执行的命令记在加入者名下：有多个执行人时逐条显示
  const multiUser = new Set(items.map((c) => c.userId)).size > 1

  return (
    <Sheet open onOpenChange={onOpenChange}>
      <SheetContent className="w-full gap-0 sm:max-w-2xl">
        <SheetHeader>
          <SheetTitle>{t("命令记录")}</SheetTitle>
          <SheetDescription>{session.title}</SheetDescription>
        </SheetHeader>
        <div className="flex min-h-0 flex-1 flex-col gap-2 overflow-y-auto px-4 pb-4">
          {commands.error ? (
            <Alert variant="destructive">
              <AlertCircleIcon aria-hidden="true" />
              <AlertDescription>{commands.error instanceof Error ? commands.error.message : t("加载失败")}</AlertDescription>
            </Alert>
          ) : commands.isLoading ? (
            Array.from({ length: 6 }, (_, i) => <Skeleton key={i} className="h-9 w-full" />)
          ) : items.length === 0 ? (
            <Empty>
              <EmptyHeader>
                <EmptyTitle>{t("这个会话没有命令记录")}</EmptyTitle>
                <EmptyDescription>{t("只记录 SSH 字符终端中执行的命令，vim、top 等全屏程序里的输入不记录。")}</EmptyDescription>
              </EmptyHeader>
            </Empty>
          ) : (
            <>
              <ol className="flex flex-col divide-y rounded-lg border">
                {items.map((c) => (
                  <li key={c.id} className="flex items-baseline gap-3 px-3 py-2">
                    <span className="text-muted-foreground shrink-0 text-xs tabular-nums">{c.created.slice(11, 19)}</span>
                    <CommandText value={c.command} blocked={c.blocked} review={c.review} />
                    {multiUser && <span className="text-muted-foreground ml-auto shrink-0 text-xs">{c.userName || t("已删除的用户")}</span>}
                  </li>
                ))}
              </ol>
              {total > items.length && (
                <p className="text-muted-foreground text-xs">
                  {t("共 {total} 条，这里只显示前 {count} 条。", { total, count: items.length })}
                </p>
              )}
            </>
          )}
        </div>
      </SheetContent>
    </Sheet>
  )
}
