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
import { api, tokenStore, type Page } from "@/lib/api"
import { useDebouncedValue } from "@/lib/use-debounced-value"
import { useServerGrid } from "@/lib/use-server-grid"
import { t, translateMessage } from "@/lib/i18n"

/** 后端 model.PasswordChangeLog；不含任何密码内容 */
type PasswordChangeLog = {
  id: string
  category: "user" | "asset"
  action: string
  targetName: string
  accountName: string
  fields: string
  operatorName: string
  clientIp: string
  success: boolean
  reason: string
  created: string
}

type Filters = { category?: string; keyword: string; success?: string; from?: number }

const ALL = "all"
const RANGES: { value: string; label: string; days?: number }[] = [
  { value: ALL, label: t("全部时间") },
  { value: "1", label: t("近 24 小时"), days: 1 },
  { value: "7", label: t("近 7 天"), days: 7 },
  { value: "30", label: t("近 30 天"), days: 30 },
  { value: "180", label: t("近 180 天"), days: 180 },
]

const ACTIONS: Record<string, string> = {
  self: t("自助修改"),
  forced: t("强制修改"),
  "admin-reset": t("管理员重置"),
  "cli-reset": t("命令行重置"),
  "asset-edit": t("编辑资产"),
  "account-edit": t("编辑资产账号"),
  "credential-edit": t("编辑授权凭证"),
  rotate: t("自动改密"),
  push: t("账号推送"),
}
const FIELDS: Record<string, string> = { password: t("密码"), "private-key": t("私钥"), passphrase: t("私钥口令") }

function toQuery(f: Filters) {
  const q = new URLSearchParams()
  if (f.category) q.set("category", f.category)
  if (f.keyword) q.set("keyword", f.keyword)
  if (f.success) q.set("success", f.success)
  if (f.from) q.set("from", String(f.from))
  return q
}

async function exportCsv(f: Filters) {
  const token = tokenStore.get()
  const res = await fetch(`/api/password-change-logs/export?${toQuery(f).toString()}`, {
    headers: { "X-Requested-With": "XMLHttpRequest", ...(token ? { "X-Auth-Token": token } : {}) },
  })
  if (!res.ok) throw new Error(t("服务器错误（{status}）", { status: res.status }))
  if ((res.headers.get("Content-Type") ?? "").includes("application/json")) {
    const json = (await res.json()) as { message?: string }
    throw new Error(json.message ?? t("导出失败"))
  }
  const name = /filename="?([^";]+)/.exec(res.headers.get("Content-Disposition") ?? "")?.[1] ?? "password-change-logs.csv"
  const url = URL.createObjectURL(await res.blob())
  const a = document.createElement("a")
  a.href = url
  a.download = name
  document.body.appendChild(a)
  a.click()
  a.remove()
  URL.revokeObjectURL(url)
}

export function PasswordChangeLogsPage() {
  const [keywordInput, setKeywordInput] = useState("")
  const [category, setCategory] = useState(ALL)
  const [result, setResult] = useState(ALL)
  const [range, setRange] = useState(ALL)
  const keyword = useDebouncedValue(keywordInput, 300)
  // 时间范围按选择时刻换算成起始时间，翻页时保持不变
  const [from, setFrom] = useState<number | undefined>(undefined)
  const filters: Filters = {
    category: category === ALL ? undefined : category,
    keyword,
    success: result === ALL ? undefined : result,
    from,
  }

  const grid = useServerGrid<PasswordChangeLog>({
    key: ["password-change-logs", category, keyword, result, from],
    fetch: (p, signal) =>
      api.get<Page<PasswordChangeLog>>(
        "/password-change-logs/paging",
        { pageIndex: p.pageIndex, pageSize: p.pageSize, ...Object.fromEntries(toQuery(filters)) },
        signal
      ),
  })

  const download = useMutation({
    mutationFn: () => exportCsv(filters),
    onSuccess: () => toast.success(t("已导出")),
    onError: (e) => toast.error(e instanceof Error ? e.message : t("导出失败")),
  })

  const columns = useMemo<ColumnDef<DataGridFeatures, PasswordChangeLog>[]>(
    () => [
      {
        id: "created",
        header: t("时间"),
        cell: ({ row }) => <span className="text-xs tabular-nums">{row.original.created}</span>,
        size: 160,
      },
      {
        id: "target",
        header: t("对象"),
        cell: ({ row }) => (
          <div className="flex flex-col gap-0.5">
            <span>{row.original.targetName}</span>
            {row.original.accountName && <span className="text-muted-foreground text-xs">{row.original.accountName}</span>}
          </div>
        ),
        size: 200,
      },
      {
        id: "action",
        header: t("方式"),
        cell: ({ row }) => (
          <div className="flex flex-col gap-0.5">
            <span>{ACTIONS[row.original.action] ?? row.original.action}</span>
            <span className="text-muted-foreground text-xs">
              {row.original.fields
                .split(",")
                .filter(Boolean)
                .map((f) => FIELDS[f] ?? f)
                .join(" / ")}
            </span>
          </div>
        ),
        size: 160,
      },
      {
        id: "operator",
        header: t("操作人"),
        cell: ({ row }) => <span>{row.original.operatorName || t("系统")}</span>,
        size: 120,
      },
      {
        id: "clientIp",
        header: t("来源 IP"),
        cell: ({ row }) => <span className="font-mono text-xs">{row.original.clientIp || "—"}</span>,
        size: 140,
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
            <Badge variant="destructive-light" size="sm">
              {t("失败")}
            </Badge>
          ),
        size: 80,
      },
      {
        id: "reason",
        header: t("失败原因"),
        cell: ({ row }) => <span className="text-muted-foreground text-xs">{translateMessage(row.original.reason) || "—"}</span>,
        size: 200,
      },
    ],
    []
  )

  const table = useTable({
    features: dataGridFeatures,
    columns,
    data: grid.rows,
    getRowId: (r: PasswordChangeLog) => r.id,
    ...grid.tableOptions,
  })

  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        title={t("改密日志")}
        description={t("用户密码与资产账号密码的修改记录，不含密码内容；只能查看和导出，不能删除")}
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
        emptyMessage={t("没有符合条件的改密记录")}
        toolbar={
          <>
            <SearchInput
              value={keywordInput}
              onChange={(v) => {
                setKeywordInput(v)
                grid.resetPage()
              }}
              placeholder={t("对象、账号或操作人")}
            />
            <Select
              value={category}
              onValueChange={(v) => {
                setCategory(v)
                grid.resetPage()
              }}
            >
              <SelectTrigger className="sm:w-32" aria-label={t("类别")}>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value={ALL}>{t("全部类别")}</SelectItem>
                <SelectItem value="user">{t("用户密码")}</SelectItem>
                <SelectItem value="asset">{t("资产账号")}</SelectItem>
              </SelectContent>
            </Select>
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
