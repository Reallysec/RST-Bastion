// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { useMemo, useState } from "react"
import { useMutation, useQueryClient } from "@tanstack/react-query"
import { type ColumnDef, useTable } from "@tanstack/react-table"
import { Trash2Icon } from "lucide-react"
import { toast } from "sonner"

import { ConfirmDialog } from "@/components/confirm-dialog"
import { GridPanel } from "@/components/grid-panel"
import { PageHeader } from "@/components/page-header"
import { Badge } from "@/components/reui/badge"
import { dataGridFeatures, type DataGridFeatures } from "@/components/reui/data-grid/data-grid"
import { DataGridTableRowSelect, DataGridTableRowSelectAll } from "@/components/reui/data-grid/data-grid-table"
import { Button } from "@/components/ui/button"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { useAuth } from "@/features/auth/auth-context"
import { api, type Page } from "@/lib/api"
import { useServerGrid } from "@/lib/use-server-grid"
import { t } from "@/lib/i18n"

type StorageLog = {
  id: string
  assetId: string
  assetName: string
  sessionId: string
  userId: string
  userName: string
  action: string
  fileName: string
  created: string
}

const ACTIONS: Record<string, { label: string; variant: "info-light" | "success-light" | "warning-light" | "destructive-light" | "primary-light" }> = {
  upload: { label: t("上传"), variant: "success-light" },
  download: { label: t("下载"), variant: "info-light" },
  edit: { label: t("编辑"), variant: "warning-light" },
  rename: { label: t("重命名"), variant: "primary-light" },
  mkdir: { label: t("新建文件夹"), variant: "primary-light" },
  rm: { label: t("删除"), variant: "destructive-light" },
  distribute: { label: t("分发"), variant: "success-light" },
  setstat: { label: t("修改属性"), variant: "warning-light" },
  symlink: { label: t("创建链接"), variant: "primary-light" },
}
const ALL = "all"

const storageLogApi = {
  paging: (q: Record<string, string | number | undefined>, signal?: AbortSignal) =>
    api.get<Page<StorageLog>>("/storage-logs/paging", q, signal),
  remove: (ids: string[]) => api.del<null>(`/storage-logs/${ids.map(encodeURIComponent).join(",")}`),
  clear: () => api.post<null>("/storage-logs/clear"),
}

/** 会话中的文件操作记录（SFTP 与 RDP 映射盘） */
export function StorageLogsPage() {
  const queryClient = useQueryClient()
  const { can, user } = useAuth()
  const locked = user?.auditDeleteLocked === true
  const [action, setAction] = useState(ALL)
  const [pending, setPending] = useState<StorageLog[] | "clear" | null>(null)

  const grid = useServerGrid<StorageLog>({
    key: ["storage-logs", action],
    fetch: (p, signal) =>
      storageLogApi.paging({ pageIndex: p.pageIndex, pageSize: p.pageSize, action: action === ALL ? undefined : action }, signal),
  })
  const act = useMutation({
    mutationFn: (p: NonNullable<typeof pending>) => (p === "clear" ? storageLogApi.clear() : storageLogApi.remove(p.map((r) => r.id))),
    onSuccess: () => {
      toast.success(t("操作成功"))
      grid.setRowSelection({})
      setPending(null)
      void queryClient.invalidateQueries({ queryKey: ["storage-logs"] })
    },
    onError: (e) => toast.error(e instanceof Error ? e.message : t("操作失败")),
  })

  const columns = useMemo<ColumnDef<DataGridFeatures, StorageLog>[]>(
    () => [
      {
        id: "select",
        header: () => <DataGridTableRowSelectAll />,
        cell: ({ row }) => <DataGridTableRowSelect row={row} />,
        enableSorting: false,
        size: 36,
      },
      { accessorKey: "userName", id: "userName", header: t("用户"), enableSorting: false, size: 120 },
      { accessorKey: "assetName", id: "assetName", header: t("资产"), enableSorting: false, size: 160 },
      {
        accessorKey: "action",
        id: "action",
        header: t("操作"),
        cell: ({ row }) => {
          const a = ACTIONS[row.original.action]
          return (
            <Badge variant={a?.variant ?? "secondary"} size="sm">
              {a?.label ?? row.original.action}
            </Badge>
          )
        },
        enableSorting: false,
        size: 100,
      },
      {
        accessorKey: "fileName",
        id: "fileName",
        header: t("文件"),
        cell: ({ row }) => (
          <span className="block truncate font-mono text-xs" title={row.original.fileName}>
            {row.original.fileName}
          </span>
        ),
        enableSorting: false,
        size: 320,
      },
      {
        accessorKey: "created",
        id: "created",
        header: t("时间"),
        cell: ({ row }) => <span className="text-muted-foreground text-xs tabular-nums">{row.original.created}</span>,
        enableSorting: false,
        size: 160,
      },
    ],
    []
  )
  const table = useTable({
    features: dataGridFeatures,
    columns,
    data: grid.rows,
    getRowId: (r: StorageLog) => r.id,
    enableRowSelection: true,
    ...grid.tableOptions,
  })
  const selected = grid.selected((r) => r.id)

  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        title={t("文件日志")}
        description={t("会话中的上传、下载、编辑、重命名与删除操作")}
        actions={
          can("storage-log-clear") && !locked && (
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
        emptyMessage={t("还没有文件操作记录")}
        toolbar={
          <>
            <Select
              value={action}
              onValueChange={(v) => {
                setAction(v)
                grid.resetPage()
              }}
            >
              <SelectTrigger className="sm:w-40" aria-label={t("操作类型")}>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value={ALL}>{t("全部操作")}</SelectItem>
                {Object.entries(ACTIONS).map(([k, v]) => (
                  <SelectItem key={k} value={k}>
                    {v.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            {selected.length > 0 && can("storage-log-del") && !locked && (
              <Button variant="outline" className="sm:ml-auto" onClick={() => setPending(selected)}>
                <Trash2Icon aria-hidden="true" />
                {t("删除所选（{count}）", { count: selected.length })}
              </Button>
            )}
          </>
        }
      />
      <ConfirmDialog
        open={pending !== null}
        onOpenChange={(o) => !o && setPending(null)}
        title={pending === "clear" ? t("清空文件日志") : t("删除文件日志")}
        description={
          pending === "clear"
            ? t("确定清空全部文件日志？此操作不可恢复。")
            : t("确定删除所选的 {count} 条记录？", { count: Array.isArray(pending) ? pending.length : 0 })
        }
        confirmText={pending === "clear" ? t("清空") : t("删除")}
        pending={act.isPending}
        onConfirm={() => pending && act.mutate(pending)}
      />
    </div>
  )
}
