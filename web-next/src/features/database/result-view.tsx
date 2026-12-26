// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { useMemo, useState } from "react"
import { type ColumnDef, type PaginationState, useTable } from "@tanstack/react-table"
import { AlertCircleIcon, BanIcon, DownloadIcon } from "lucide-react"

import { Alert, AlertDescription } from "@/components/reui/alert"
import { Badge } from "@/components/reui/badge"
import { DataGrid, DataGridContainer, dataGridFeatures, type DataGridFeatures } from "@/components/reui/data-grid/data-grid"
import { DataGridPagination } from "@/components/reui/data-grid/data-grid-pagination"
import { DataGridScrollArea } from "@/components/reui/data-grid/data-grid-scroll-area"
import { DataGridTable } from "@/components/reui/data-grid/data-grid-table"
import { Button } from "@/components/ui/button"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { dataGridZh } from "@/lib/data-grid-i18n"
import { t, translateMessage } from "@/lib/i18n"
import type { Result } from "./db-api"

type Row = Result["rows"] extends (infer R)[] | undefined ? R : never

function Cell({ value }: { value: Row[number] }) {
  if (value === null) return <span className="text-muted-foreground italic">NULL</span>
  return <span className="font-mono text-xs whitespace-pre">{String(value)}</span>
}

/** 结果集表格：服务端已按“最多返回行数”截断，这里在浏览器里分页 */
function RowsGrid({ result }: { result: Result }) {
  const [pagination, setPagination] = useState<PaginationState>({ pageIndex: 0, pageSize: 50 })
  const rows = result.rows ?? []
  const columns = useMemo<ColumnDef<DataGridFeatures, Row>[]>(
    () =>
      (result.columns ?? []).map((c, i) => ({
        id: `c${i}`,
        accessorFn: (r: Row) => r[i],
        header: () => (
          <span className="flex flex-col leading-tight" title={c.type}>
            <span className="font-medium">{c.name}</span>
          </span>
        ),
        cell: ({ row }) => <Cell value={row.original[i]} />,
        size: 160,
      })),
    [result.columns],
  )
  const table = useTable({
    features: dataGridFeatures,
    columns,
    data: rows,
    rowCount: rows.length,
    state: { pagination },
    onPaginationChange: setPagination,
  })
  return (
    <DataGrid table={table} recordCount={rows.length} emptyMessage={t("没有数据")} i18n={dataGridZh} tableLayout={{ headerSticky: true, dense: true, cellBorder: true }}>
      <div className="flex min-h-0 w-full flex-1 flex-col gap-2">
        <DataGridContainer className="min-h-0 flex-1">
          <DataGridScrollArea>
            <DataGridTable />
          </DataGridScrollArea>
        </DataGridContainer>
        <DataGridPagination />
      </div>
    </DataGrid>
  )
}

function Summary({ result }: { result: Result }) {
  const ms = t("{ms} 毫秒", { ms: result.durationMs })
  if (result.kind === "rows") {
    const n = result.rows?.length ?? 0
    return (
      <span className="text-muted-foreground flex items-center gap-2 text-xs">
        {t("{count} 行", { count: n })} · {ms}
        {result.truncated && (
          <Badge variant="warning-light" size="sm">
            {t("已截断")}
          </Badge>
        )}
      </span>
    )
  }
  if (result.kind === "exec") return <span className="text-muted-foreground text-xs">{t("影响 {count} 行", { count: result.affected })} · {ms}</span>
  return <span className="text-muted-foreground text-xs">{ms}</span>
}

function OneResult({ result, index, canExport, onExport }: { result: Result; index: number; canExport: boolean; onExport: (index: number) => void }) {
  return (
    <div className="flex min-h-0 flex-1 flex-col gap-2" data-testid="db-result" data-kind={result.kind}>
      <div className="flex items-center gap-2">
        <code className="text-muted-foreground min-w-0 flex-1 truncate font-mono text-xs" title={result.statement}>
          {result.statement}
        </code>
        <Summary result={result} />
        {result.kind === "rows" && canExport && (
          <Button size="xs" variant="outline" onClick={() => onExport(index)}>
            <DownloadIcon aria-hidden="true" />
            {t("导出 CSV")}
          </Button>
        )}
      </div>
      {result.kind === "rows" && <RowsGrid result={result} />}
      {result.kind === "exec" && <p className="text-sm">{t("执行成功")}</p>}
      {result.kind === "reply" && <pre className="bg-muted overflow-auto rounded p-2 font-mono text-xs">{result.reply}</pre>}
      {(result.kind === "error" || result.kind === "blocked") && (
        <Alert variant="destructive" role="alert">
          {result.kind === "blocked" ? <BanIcon aria-hidden="true" /> : <AlertCircleIcon aria-hidden="true" />}
          <AlertDescription className="font-mono text-xs break-all whitespace-pre-wrap">{translateMessage(result.error ?? "")}</AlertDescription>
        </Alert>
      )}
    </div>
  )
}

/** 一次执行的全部结果：多条语句时每条一个标签页，默认显示最后一条 */
export function ResultView({ results, canExport, onExport }: { results: Result[]; canExport: boolean; onExport: (index: number) => void }) {
  const [tab, setTab] = useState(String(results.length - 1))
  if (results.length === 1) return <OneResult result={results[0]} index={0} canExport={canExport} onExport={onExport} />
  return (
    <Tabs value={tab} onValueChange={setTab} className="flex min-h-0 flex-1 flex-col">
      <TabsList className="max-w-full justify-start overflow-x-auto">
        {results.map((r, i) => (
          <TabsTrigger key={i} value={String(i)} className="flex-none">
            {r.kind === "error" || r.kind === "blocked" ? <AlertCircleIcon aria-hidden="true" className="text-destructive" /> : null}
            {t("结果 {n}", { n: i + 1 })}
          </TabsTrigger>
        ))}
      </TabsList>
      {results.map((r, i) => (
        <TabsContent key={i} value={String(i)} className="flex min-h-0 flex-1 flex-col">
          <OneResult result={r} index={i} canExport={canExport} onExport={onExport} />
        </TabsContent>
      ))}
    </Tabs>
  )
}
