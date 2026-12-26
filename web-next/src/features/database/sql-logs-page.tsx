// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { useMemo, useState } from "react"
import { useQuery } from "@tanstack/react-query"
import { type ColumnDef, useTable } from "@tanstack/react-table"
import { AlertCircleIcon } from "lucide-react"

import { GridPanel } from "@/components/grid-panel"
import { PageHeader } from "@/components/page-header"
import { SearchInput } from "@/components/search-input"
import { Alert, AlertDescription } from "@/components/reui/alert"
import { Badge } from "@/components/reui/badge"
import { dataGridFeatures, type DataGridFeatures } from "@/components/reui/data-grid/data-grid"
import { Empty, EmptyHeader, EmptyTitle } from "@/components/ui/empty"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet"
import { Skeleton } from "@/components/ui/skeleton"
import { api, type Page } from "@/lib/api"
import { t, translateMessage } from "@/lib/i18n"
import { useDebouncedValue } from "@/lib/use-debounced-value"
import { useServerGrid } from "@/lib/use-server-grid"
import { dbApi, type DbStatement } from "./db-api"

const ALL = "all"

const REVIEW_LABEL: Record<string, string> = {
  approved: t("复核通过"),
  rejected: t("复核驳回"),
  timeout: t("复核超时"),
  canceled: t("复核已取消"),
}

function StatementText({ s }: { s: DbStatement }) {
  return (
    <span className="flex min-w-0 flex-col gap-1">
      <span className="flex min-w-0 items-baseline gap-2">
        {s.blocked && (
          <Badge variant="destructive-light" size="sm" className="shrink-0">
            {t("已拦截")}
          </Badge>
        )}
        {s.action === "export" && (
          <Badge variant="info-light" size="sm" className="shrink-0">
            {t("导出")}
          </Badge>
        )}
        {s.action === "alert" && (
          <Badge variant="warning-light" size="sm" className="shrink-0">
            {t("告警")}
          </Badge>
        )}
        {s.review && (
          <Badge variant={s.review === "approved" ? "success-light" : "destructive-light"} size="sm" className="shrink-0" data-review={s.review}>
            {REVIEW_LABEL[s.review] ?? s.review}
          </Badge>
        )}
        <code className="font-mono text-xs break-all whitespace-pre-wrap">
          {s.statement}
        </code>
      </span>
      {s.truncated && s.digest && (
        <span className="text-muted-foreground font-mono text-xs break-all" title={t("语句全文的 SHA-256")}>
          sha256 {s.digest}
        </span>
      )}
      {s.error && <span className="text-destructive font-mono text-xs break-all">{translateMessage(s.error)}</span>}
    </span>
  )
}

function Outcome({ s }: { s: DbStatement }) {
  return (
    <span className="text-muted-foreground text-xs tabular-nums">
      {s.rows >= 0 ? t("{count} 行", { count: s.rows }) : "—"} · {t("{ms} 毫秒", { ms: s.durationMs })}
    </span>
  )
}

/** 数据库会话里执行的语句（网页客户端与原生客户端） */
export function SqlLogsPage() {
  const [input, setInput] = useState("")
  const keyword = useDebouncedValue(input, 300)
  const [status, setStatus] = useState(ALL)
  const grid = useServerGrid<DbStatement>({
    key: ["db-statements", keyword, status],
    fetch: (p, signal) =>
      dbApi.statements({ pageIndex: p.pageIndex, pageSize: p.pageSize, keyword: keyword || undefined, status: status === ALL ? undefined : status }, signal),
  })

  const columns = useMemo<ColumnDef<DataGridFeatures, DbStatement>[]>(
    () => [
      {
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
        size: 140,
      },
      {
        id: "asset",
        header: t("资产"),
        cell: ({ row }) => (
          <div className="flex min-w-0 flex-col gap-0.5">
            <span className="truncate">{row.original.assetName || t("已删除的资产")}</span>
            <span className="text-muted-foreground font-mono text-xs">
              {row.original.username}
              {row.original.database && ` · ${row.original.database}`}
            </span>
          </div>
        ),
        size: 170,
      },
      {
        id: "statement",
        header: t("语句"),
        cell: ({ row }) => <StatementText s={row.original} />,
        size: 420,
      },
      {
        id: "outcome",
        header: t("结果"),
        cell: ({ row }) => (
          <div className="flex flex-col gap-0.5">
            <Outcome s={row.original} />
            <span className="text-muted-foreground text-xs">{row.original.source === "native" ? t("客户端") : t("网页")}</span>
          </div>
        ),
        size: 130,
      },
    ],
    [],
  )
  const table = useTable({ features: dataGridFeatures, columns, data: grid.rows, getRowId: (r: DbStatement) => r.id, ...grid.tableOptions })

  return (
    <div className="flex flex-col gap-6">
      <PageHeader title={t("SQL 日志")} description={t("数据库会话中执行的语句，随会话一起保留和删除")} />
      <GridPanel
        table={table}
        total={grid.total}
        isLoading={grid.isLoading}
        error={grid.query.error}
        onRetry={() => void grid.query.refetch()}
        emptyMessage={keyword || status !== ALL ? t("没有匹配的语句") : t("还没有 SQL 记录")}
        toolbar={
          <>
            <SearchInput
              value={input}
              onChange={(v) => {
                setInput(v)
                grid.resetPage()
              }}
              placeholder={t("搜索语句")}
            />
            <Select
              value={status}
              onValueChange={(v) => {
                setStatus(v)
                grid.resetPage()
              }}
            >
              <SelectTrigger aria-label={t("状态")} className="sm:w-36">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value={ALL}>{t("全部")}</SelectItem>
                <SelectItem value="blocked">{t("已拦截")}</SelectItem>
                <SelectItem value="error">{t("执行出错")}</SelectItem>
              </SelectContent>
            </Select>
          </>
        }
      />
    </div>
  )
}

const SHEET_LIMIT = 500

/** 单个数据库会话按顺序执行的语句（历史会话的「SQL 记录」） */
export function DbStatementsSheet({ session, onOpenChange }: { session: { id: string; title: string }; onOpenChange: (open: boolean) => void }) {
  const q = useQuery({
    queryKey: ["db-statements", "session", session.id],
    queryFn: ({ signal }) =>
      api.get<Page<DbStatement>>(`/sessions/${encodeURIComponent(session.id)}/db-statements/paging`, { pageIndex: 1, pageSize: SHEET_LIMIT, order: "ascend" }, signal),
  })
  const items = q.data?.items ?? []
  const total = q.data?.total ?? 0
  return (
    <Sheet open onOpenChange={onOpenChange}>
      <SheetContent className="w-full gap-0 sm:max-w-2xl">
        <SheetHeader>
          <SheetTitle>{t("SQL 记录")}</SheetTitle>
          <SheetDescription>{session.title}</SheetDescription>
        </SheetHeader>
        <div className="flex min-h-0 flex-1 flex-col gap-2 overflow-y-auto px-4 pb-4">
          {q.error ? (
            <Alert variant="destructive">
              <AlertCircleIcon aria-hidden="true" />
              <AlertDescription>{q.error instanceof Error ? q.error.message : t("加载失败")}</AlertDescription>
            </Alert>
          ) : q.isLoading ? (
            Array.from({ length: 6 }, (_, i) => <Skeleton key={i} className="h-9 w-full" />)
          ) : items.length === 0 ? (
            <Empty>
              <EmptyHeader>
                <EmptyTitle>{t("这个会话没有执行语句")}</EmptyTitle>
              </EmptyHeader>
            </Empty>
          ) : (
            <>
              <ol className="flex flex-col divide-y rounded-lg border">
                {items.map((s) => (
                  <li key={s.id} className="flex items-baseline gap-3 px-3 py-2">
                    <span className="text-muted-foreground shrink-0 text-xs tabular-nums">{s.created.slice(11, 19)}</span>
                    <div className="flex min-w-0 flex-1 flex-col gap-1">
                      <StatementText s={s} />
                      <Outcome s={s} />
                    </div>
                  </li>
                ))}
              </ol>
              {total > items.length && <p className="text-muted-foreground text-xs">{t("共 {total} 条，这里只显示前 {count} 条。", { total, count: items.length })}</p>}
            </>
          )}
        </div>
      </SheetContent>
    </Sheet>
  )
}
