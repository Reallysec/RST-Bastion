// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { useMemo, useState } from "react"
import { useMutation } from "@tanstack/react-query"
import { type ColumnDef, useTable } from "@tanstack/react-table"
import { DownloadIcon } from "lucide-react"
import { toast } from "sonner"

import { GridPanel } from "@/components/grid-panel"
import { PageHeader } from "@/components/page-header"
import { SearchInput } from "@/components/search-input"
import { Badge } from "@/components/reui/badge"
import { dataGridFeatures, type DataGridFeatures } from "@/components/reui/data-grid/data-grid"
import { Button } from "@/components/ui/button"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Spinner } from "@/components/ui/spinner"
import { api, orgHeader, tokenStore, type Page } from "@/lib/api"
import { useDebouncedValue } from "@/lib/use-debounced-value"
import { useServerGrid } from "@/lib/use-server-grid"
import { t, translateMessage } from "@/lib/i18n"

/** 参数里服务端写入的占位说明存的是中文，按界面语言显示；只替换整个字符串值，不碰用户填的内容 */
const paramsText = (s: string) =>
  s.replace(/"（\d+ 字节）"|"（文件上传）"|"（无法解析的请求体）"/g, (m) => `"${translateMessage(m.slice(1, -1))}"`)

type OperationLog = {
  id: string
  username: string
  nickname: string
  clientIp: string
  method: string
  path: string
  uri: string
  action: string
  params: string
  success: boolean
  message: string
  created: string
}

type Filters = { username: string; keyword: string; success?: string; from?: number }

const ALL = "all"
const RANGES: { value: string; label: string; days?: number }[] = [
  { value: ALL, label: t("全部时间") },
  { value: "1", label: t("近 24 小时"), days: 1 },
  { value: "7", label: t("近 7 天"), days: 7 },
  { value: "30", label: t("近 30 天"), days: 30 },
  { value: "180", label: t("近 180 天"), days: 180 },
]

const operationLogApi = {
  paging: (q: Record<string, string | number | undefined>, signal?: AbortSignal) =>
    api.get<Page<OperationLog>>("/operation-logs/paging", q, signal),
}

function toQuery(f: Filters) {
  const q = new URLSearchParams()
  if (f.username) q.set("username", f.username)
  if (f.keyword) q.set("keyword", f.keyword)
  if (f.success) q.set("success", f.success)
  if (f.from) q.set("from", String(f.from))
  return q
}

async function exportCsv(f: Filters) {
  const token = tokenStore.get()
  const res = await fetch(`/api/operation-logs/export?${toQuery(f).toString()}`, {
    headers: { "X-Requested-With": "XMLHttpRequest", ...orgHeader(), ...(token ? { "X-Auth-Token": token } : {}) },
  })
  if (!res.ok) throw new Error(t("服务器错误（{status}）", { status: res.status }))
  if ((res.headers.get("Content-Type") ?? "").includes("application/json")) {
    const json = (await res.json()) as { message?: string }
    throw new Error(json.message ?? t("导出失败"))
  }
  const name = /filename="?([^";]+)/.exec(res.headers.get("Content-Disposition") ?? "")?.[1] ?? "operation-logs.csv"
  const url = URL.createObjectURL(await res.blob())
  const a = document.createElement("a")
  a.href = url
  a.download = name
  document.body.appendChild(a)
  a.click()
  a.remove()
  URL.revokeObjectURL(url)
}

export function OperationLogsPage() {
  const [userInput, setUserInput] = useState("")
  const [keywordInput, setKeywordInput] = useState("")
  const [result, setResult] = useState(ALL)
  const [range, setRange] = useState(ALL)
  const username = useDebouncedValue(userInput, 300)
  const keyword = useDebouncedValue(keywordInput, 300)

  // 时间范围按选择时刻换算成起始时间，翻页时保持不变
  const [from, setFrom] = useState<number | undefined>(undefined)
  const filters: Filters = { username, keyword, success: result === ALL ? undefined : result, from }

  const grid = useServerGrid<OperationLog>({
    key: ["operation-logs", username, keyword, result, from],
    fetch: (p, signal) => operationLogApi.paging({ pageIndex: p.pageIndex, pageSize: p.pageSize, ...Object.fromEntries(toQuery(filters)) }, signal),
  })

  const download = useMutation({
    mutationFn: () => exportCsv(filters),
    onSuccess: () => toast.success(t("已导出")),
    onError: (e) => toast.error(e instanceof Error ? e.message : t("导出失败")),
  })

  const columns = useMemo<ColumnDef<DataGridFeatures, OperationLog>[]>(
    () => [
      {
        id: "created",
        header: t("时间"),
        cell: ({ row }) => <span className="text-xs tabular-nums">{row.original.created}</span>,
        size: 160,
      },
      {
        id: "user",
        header: t("操作人"),
        cell: ({ row }) => (
          <div className="flex flex-col gap-0.5">
            <span>{row.original.nickname || row.original.username}</span>
            {row.original.nickname && <span className="text-muted-foreground text-xs">{row.original.username}</span>}
          </div>
        ),
        size: 140,
      },
      {
        accessorKey: "clientIp",
        id: "clientIp",
        header: t("来源 IP"),
        cell: ({ row }) => <span className="font-mono text-xs">{row.original.clientIp}</span>,
        size: 140,
      },
      {
        id: "action",
        header: t("操作"),
        cell: ({ row }) => (
          <div className="flex flex-col gap-0.5">
            <span>{row.original.action.split(" / ").map((s) => t(s)).join(" / ")}</span>
            <span className="text-muted-foreground font-mono text-xs">
              {row.original.method} {row.original.uri}
            </span>
          </div>
        ),
        size: 260,
      },
      {
        id: "params",
        header: t("参数"),
        cell: ({ row }) =>
          row.original.params ? (
            <span className="text-muted-foreground block truncate font-mono text-xs" title={paramsText(row.original.params)}>
              {paramsText(row.original.params)}
            </span>
          ) : (
            <span className="text-muted-foreground text-xs">—</span>
          ),
        size: 260,
      },
      {
        id: "result",
        header: t("结果"),
        cell: ({ row }) =>
          row.original.success ? (
            <Badge variant="success-light" size="sm">
              {t("成功")}
            </Badge>
          ) : (
            <Badge variant="destructive-light" size="sm" title={translateMessage(row.original.message) || undefined}>
              {t("失败")}
            </Badge>
          ),
        size: 80,
      },
      {
        accessorKey: "message",
        id: "message",
        header: t("失败原因"),
        cell: ({ row }) => <span className="text-muted-foreground text-xs">{translateMessage(row.original.message) || "—"}</span>,
        size: 180,
      },
    ],
    []
  )

  const table = useTable({
    features: dataGridFeatures,
    columns,
    data: grid.rows,
    getRowId: (r: OperationLog) => r.id,
    ...grid.tableOptions,
  })

  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        title={t("操作日志")}
        description={t("登录用户的全部修改类操作（增删改、执行、授权等），密码等敏感参数已脱敏；日志只能查看和导出，不能删除")}
        actions={
          <Button variant="outline" disabled={download.isPending} onClick={() => download.mutate()}>
            {download.isPending ? <Spinner /> : <DownloadIcon aria-hidden="true" />}
            {t("导出 CSV")}
          </Button>
        }
      />
      <GridPanel
        table={table}
        total={grid.total}
        isLoading={grid.isLoading}
        error={grid.query.error}
        onRetry={() => void grid.query.refetch()}
        emptyMessage={t("没有符合条件的操作记录")}
        toolbar={
          <>
            <SearchInput
              value={userInput}
              onChange={(v) => {
                setUserInput(v)
                grid.resetPage()
              }}
              placeholder={t("操作人")}
            />
            <SearchInput
              value={keywordInput}
              onChange={(v) => {
                setKeywordInput(v)
                grid.resetPage()
              }}
              placeholder={t("操作名称或请求地址")}
            />
            <Select
              value={result}
              onValueChange={(v) => {
                setResult(v)
                grid.resetPage()
              }}
            >
              <SelectTrigger className="sm:w-32" aria-label={t("操作结果")}>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value={ALL}>{t("全部结果")}</SelectItem>
                <SelectItem value="true">{t("成功")}</SelectItem>
                <SelectItem value="false">{t("失败")}</SelectItem>
              </SelectContent>
            </Select>
            <Select
              value={range}
              onValueChange={(v) => {
                setRange(v)
                const days = RANGES.find((r) => r.value === v)?.days
                setFrom(days ? Date.now() - days * 24 * 3600 * 1000 : undefined)
                grid.resetPage()
              }}
            >
              <SelectTrigger className="sm:w-36" aria-label={t("时间范围")}>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {RANGES.map((r) => (
                  <SelectItem key={r.value} value={r.value}>
                    {r.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </>
        }
      />
    </div>
  )
}
