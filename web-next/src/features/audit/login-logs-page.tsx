// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { useMemo, useState } from "react"
import { useMutation, useQueryClient } from "@tanstack/react-query"
import { type ColumnDef, useTable } from "@tanstack/react-table"
import { LogOutIcon, Trash2Icon } from "lucide-react"
import { toast } from "sonner"

import { ConfirmDialog } from "@/components/confirm-dialog"
import { GridPanel } from "@/components/grid-panel"
import { PageHeader } from "@/components/page-header"
import { SearchInput } from "@/components/search-input"
import { Badge } from "@/components/reui/badge"
import { dataGridFeatures, type DataGridFeatures } from "@/components/reui/data-grid/data-grid"
import { DataGridTableRowSelect, DataGridTableRowSelectAll } from "@/components/reui/data-grid/data-grid-table"
import { Button } from "@/components/ui/button"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { useAuth } from "@/features/auth/auth-context"
import { api, type Page } from "@/lib/api"
import { useDebouncedValue } from "@/lib/use-debounced-value"
import { useServerGrid } from "@/lib/use-server-grid"
import { t, translateMessage } from "@/lib/i18n"

type LoginLog = {
  id: string
  username: string
  clientIp: string
  clientUserAgent: string
  loginTime: string
  logoutTime: string
  remember: boolean
  state: "0" | "1"
  reason: string
}

const ALL = "all"
const loginLogApi = {
  paging: (q: Record<string, string | number | undefined>, signal?: AbortSignal) =>
    api.get<Page<LoginLog>>("/login-logs/paging", q, signal),
  remove: (ids: string[]) => api.del<null>(`/login-logs/${ids.map(encodeURIComponent).join(",")}`),
  logout: (ids: string[]) => api.post<null>(`/login-logs/${ids.map(encodeURIComponent).join(",")}/logout`),
  clear: () => api.post<null>("/login-logs/clear"),
}

const blankTime = (v: string) => (v && !v.startsWith("0001") ? v : "")

export function LoginLogsPage() {
  const queryClient = useQueryClient()
  const { can, user } = useAuth()
  const locked = user?.auditDeleteLocked === true
  const [keyword, setKeyword] = useState("")
  const [ip, setIp] = useState("")
  const [state, setState] = useState(ALL)
  const username = useDebouncedValue(keyword, 300)
  const clientIp = useDebouncedValue(ip, 300)
  const [pending, setPending] = useState<{ rows: LoginLog[] } | "clear" | null>(null)

  const grid = useServerGrid<LoginLog>({
    key: ["login-logs", username, clientIp, state],
    fetch: (p, signal) =>
      loginLogApi.paging(
        { pageIndex: p.pageIndex, pageSize: p.pageSize, username, clientIp, state: state === ALL ? undefined : state },
        signal
      ),
  })

  const act = useMutation({
    mutationFn: (p: NonNullable<typeof pending>) =>
      p === "clear" ? loginLogApi.clear() : (locked ? loginLogApi.logout : loginLogApi.remove)(p.rows.map((r) => r.id)),
    onSuccess: () => {
      toast.success(t("操作成功"))
      grid.setRowSelection({})
      setPending(null)
      void queryClient.invalidateQueries({ queryKey: ["login-logs"] })
    },
    onError: (e) => toast.error(e instanceof Error ? e.message : t("操作失败")),
  })

  const columns = useMemo<ColumnDef<DataGridFeatures, LoginLog>[]>(
    () => [
      {
        id: "select",
        header: () => <DataGridTableRowSelectAll />,
        cell: ({ row }) => <DataGridTableRowSelect row={row} />,
        size: 36,
      },
      { accessorKey: "username", id: "username", header: t("用户名"), size: 140 },
      {
        accessorKey: "clientIp",
        id: "clientIp",
        header: t("来源 IP"),
        cell: ({ row }) => <span className="font-mono text-xs">{row.original.clientIp}</span>,
        size: 150,
      },
      {
        accessorKey: "clientUserAgent",
        id: "ua",
        header: t("客户端"),
        cell: ({ row }) => (
          <span className="text-muted-foreground block truncate text-xs" title={row.original.clientUserAgent}>
            {row.original.clientUserAgent}
          </span>
        ),
        size: 220,
      },
      {
        id: "state",
        header: t("结果"),
        cell: ({ row }) => {
          const r = row.original
          if (r.state !== "1")
            return (
              <Badge variant="destructive-light" size="sm" title={r.reason ? translateMessage(r.reason) : undefined}>
                {t("失败")}
              </Badge>
            )
          return blankTime(r.logoutTime) ? (
            <Badge variant="secondary" size="sm">
              {t("已退出")}
            </Badge>
          ) : (
            <Badge variant="success-light" size="sm">
              {t("在线")}
            </Badge>
          )
        },
        size: 90,
      },
      {
        id: "time",
        header: t("登录 / 退出时间"),
        cell: ({ row }) => (
          <div className="flex flex-col gap-0.5 text-xs tabular-nums">
            <span>{blankTime(row.original.loginTime) || "—"}</span>
            <span className="text-muted-foreground">{blankTime(row.original.logoutTime) || "—"}</span>
          </div>
        ),
        size: 170,
      },
      {
        accessorKey: "reason",
        id: "reason",
        header: t("说明"),
        cell: ({ row }) => <span className="text-muted-foreground text-xs">{row.original.reason ? translateMessage(row.original.reason) : "—"}</span>,
        size: 160,
      },
    ],
    []
  )

  const table = useTable({
    features: dataGridFeatures,
    columns,
    data: grid.rows,
    getRowId: (r: LoginLog) => r.id,
    enableRowSelection: true,
    ...grid.tableOptions,
  })
  const allSelected = grid.selected((r) => r.id)
  // 禁止删除时只能让仍在线的登录下线
  const selected = locked ? allSelected.filter((r) => r.state === "1" && !blankTime(r.logoutTime)) : allSelected

  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        title={t("登录日志")}
        description={locked ? t("Web 与 SSH 登录记录") : t("Web 与 SSH 登录记录；删除在线记录会让该登录立即下线")}
        actions={
          can("login-log-clear") && !locked && (
            <Button variant="outline" onClick={() => setPending("clear")}>
              <Trash2Icon aria-hidden="true" />
              {t("清空")}
            </Button>
          )
        }
      />
      <GridPanel
        table={table}
        total={grid.total}
        isLoading={grid.isLoading}
        error={grid.query.error}
        onRetry={() => void grid.query.refetch()}
        emptyMessage={t("没有符合条件的登录记录")}
        toolbar={
          <>
            <SearchInput
              value={keyword}
              onChange={(v) => {
                setKeyword(v)
                grid.resetPage()
              }}
              placeholder={t("用户名")}
            />
            <SearchInput
              value={ip}
              onChange={(v) => {
                setIp(v)
                grid.resetPage()
              }}
              placeholder={t("来源 IP")}
            />
            <Select
              value={state}
              onValueChange={(v) => {
                setState(v)
                grid.resetPage()
              }}
            >
              <SelectTrigger className="sm:w-32" aria-label={t("登录结果")}>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value={ALL}>{t("全部结果")}</SelectItem>
                <SelectItem value="1">{t("成功")}</SelectItem>
                <SelectItem value="0">{t("失败")}</SelectItem>
              </SelectContent>
            </Select>
            {selected.length > 0 && can("login-log-del") && (
              <Button variant="outline" className="sm:ml-auto" onClick={() => setPending({ rows: selected })}>
                {locked ? <LogOutIcon aria-hidden="true" /> : <Trash2Icon aria-hidden="true" />}
                {locked ? t("强制下线（{count}）", { count: selected.length }) : t("删除所选（{count}）", { count: selected.length })}
              </Button>
            )}
          </>
        }
      />
      <ConfirmDialog
        open={pending !== null}
        onOpenChange={(o) => !o && setPending(null)}
        title={pending === "clear" ? t("清空登录日志") : locked ? t("强制下线") : t("删除登录日志")}
        description={
          pending === "clear"
            ? t("确定清空全部登录日志？所有在线用户都会被强制下线。")
            : locked
              ? t("确定让所选的 {count} 个登录立即下线？登录记录会保留。", { count: pending?.rows.length ?? 0 })
              : t("确定删除所选的 {count} 条记录？其中仍在线的登录会被强制下线。", { count: pending?.rows.length ?? 0 })
        }
        confirmText={pending === "clear" ? t("清空") : locked ? t("强制下线") : t("删除")}
        pending={act.isPending}
        onConfirm={() => pending && act.mutate(pending)}
      />
    </div>
  )
}
