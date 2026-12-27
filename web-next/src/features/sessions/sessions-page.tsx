// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { useMemo, useState } from "react"
import { useMutation, useQueryClient } from "@tanstack/react-query"
import { type ColumnDef, useTable } from "@tanstack/react-table"
import { CheckCheckIcon, DownloadIcon, EyeIcon, HistoryIcon, ListIcon, MoreHorizontalIcon, PlayIcon, Trash2Icon, UnplugIcon } from "lucide-react"
import { toast } from "sonner"

import { ConfirmDialog } from "@/components/confirm-dialog"
import { GridPanel } from "@/components/grid-panel"
import { PageHeader } from "@/components/page-header"
import { Badge } from "@/components/reui/badge"
import { dataGridFeatures, type DataGridFeatures } from "@/components/reui/data-grid/data-grid"
import { DataGridTableRowSelect, DataGridTableRowSelectAll } from "@/components/reui/data-grid/data-grid-table"
import { Button } from "@/components/ui/button"
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { useAuth } from "@/features/auth/auth-context"
import { SessionCommandsSheet } from "@/features/audit/command-logs-page"
import { PROTOCOLS } from "@/features/assets/asset-api"
import { ee } from "@/ee-registry"
import { withOrg } from "@/lib/api"
import { useServerGrid } from "@/lib/use-server-grid"
import { DbStatementsSheet } from "@/features/database/sql-logs-page"
import { blankTime, durationText, isDbMode, isTerminalMode, monitorPath, playbackPath, sessionApi, type SessionRow } from "./session-api"
import { t, translateMessage } from "@/lib/i18n"
import { cn } from "@/lib/utils"

const ALL = "all"

// 远端关闭（-1）和管理员强制断开（802）是正常结束，只有连接失败才标红
const FORCED_DISCONNECT = 802
function connectFailed(code: number) {
  return code > 0 && code !== FORCED_DISCONNECT
}
type Kind = "online" | "history"
type Pending = { action: "disconnect" | "delete" | "clear"; rows: SessionRow[] } | null

function openWindow(path: string) {
  window.open(path, "_blank", "noopener")
}

export function SessionsPage({ kind }: { kind: Kind }) {
  const queryClient = useQueryClient()
  const { can, user } = useAuth()
  const canDelete = can("offline-session-del") && !user?.auditDeleteLocked
  const online = kind === "online"
  const [protocol, setProtocol] = useState(ALL)
  const [reviewed, setReviewed] = useState(ALL)
  const [pending, setPending] = useState<Pending>(null)
  const [commandsOf, setCommandsOf] = useState<SessionRow | null>(null)
  const [participantsOf, setParticipantsOf] = useState<SessionRow | null>(null)
  const [eventsOf, setEventsOf] = useState<SessionRow | null>(null)
  const canParticipants = online && can("online-session-participants")

  const grid = useServerGrid<SessionRow>({
    key: ["sessions", kind, protocol, reviewed],
    fetch: (p, signal) =>
      sessionApi.paging(
        {
          pageIndex: p.pageIndex,
          pageSize: p.pageSize,
          status: online ? "connected" : "disconnected",
          protocol: protocol === ALL ? undefined : protocol,
          reviewed: !online && reviewed !== ALL ? reviewed : undefined,
        },
        signal,
      ),
    // 在线会话每 5 秒刷新一次
    refetchInterval: online ? 5000 : undefined,
  })

  const invalidate = () => void queryClient.invalidateQueries({ queryKey: ["sessions"] })

  const act = useMutation({
    mutationFn: async (p: NonNullable<Pending>) => {
      const ids = p.rows.map((r) => r.id)
      if (p.action === "disconnect") return sessionApi.disconnect(ids)
      if (p.action === "delete") return sessionApi.remove(ids)
      return sessionApi.clear()
    },
    onSuccess: (_, p) => {
      toast.success(p.action === "disconnect" ? t("已断开会话") : p.action === "delete" ? t("已删除会话") : t("已清空历史会话"))
      grid.setRowSelection({})
      setPending(null)
      invalidate()
    },
    onError: (e) => toast.error(e instanceof Error ? e.message : t("操作失败")),
  })

  const markReviewed = useMutation({
    mutationFn: ({ ids, value }: { ids: string[] | "all"; value: boolean }) =>
      ids === "all" ? sessionApi.reviewedAll() : value ? sessionApi.reviewed(ids) : sessionApi.unreviewed(ids),
    onSuccess: () => {
      grid.setRowSelection({})
      invalidate()
    },
    onError: (e) => toast.error(e instanceof Error ? e.message : t("操作失败")),
  })

  const columns = useMemo<ColumnDef<DataGridFeatures, SessionRow>[]>(
    () => [
      {
        id: "select",
        header: () => <DataGridTableRowSelectAll />,
        cell: ({ row }) => <DataGridTableRowSelect row={row} />,
        size: 36,
      },
      {
        id: "asset",
        header: t("资产"),
        cell: ({ row }) => (
          <div className="flex min-w-0 flex-col gap-0.5">
            <span className="flex items-center gap-1.5 truncate font-medium">
              {row.original.assetName || t("已删除的资产")}
              {!online && !row.original.reviewed && (
                <Badge variant="warning-light" size="xs">
                  {t("未审阅")}
                </Badge>
              )}
            </span>
            <span className="text-muted-foreground font-mono text-xs">
              {row.original.username}@{row.original.ip}:{row.original.port}
            </span>
            {!online && row.original.code !== 0 && row.original.message && (
              <span
                className={cn("truncate text-xs", connectFailed(row.original.code) ? "text-destructive" : "text-muted-foreground")}
                title={translateMessage(row.original.message)}
              >
                {translateMessage(row.original.message)}
              </span>
            )}
          </div>
        ),
        size: 240,
      },
      {
        accessorKey: "protocol",
        id: "protocol",
        header: t("协议"),
        cell: ({ row }) => (
          <Badge variant="info-light" size="sm">
            {/* 原生 SFTP 客户端的会话（模式 sftp，没有录像） */}
            {row.original.mode === "sftp" ? "SFTP" : row.original.protocol.toUpperCase()}
          </Badge>
        ),
        size: 90,
      },
      {
        id: "user",
        header: t("用户"),
        cell: ({ row }) => (
          <div className="flex min-w-0 flex-col gap-0.5">
            <span className="truncate">{row.original.creatorName || "—"}</span>
            <span className="text-muted-foreground font-mono text-xs">{row.original.clientIp}</span>
          </div>
        ),
        size: 160,
      },
      {
        id: "time",
        header: online ? t("接入时间") : t("时间"),
        cell: ({ row }) => (
          <div className="flex flex-col gap-0.5 text-xs tabular-nums">
            <span>{blankTime(row.original.connectedTime)}</span>
            {!online && <span className="text-muted-foreground">{blankTime(row.original.disconnectedTime)}</span>}
          </div>
        ),
        size: 170,
      },
      {
        id: "duration",
        header: t("时长"),
        cell: ({ row }) => (
          <span className="text-xs tabular-nums">
            {durationText(row.original.connectedTime, online ? undefined : row.original.disconnectedTime)}
          </span>
        ),
        size: 90,
      },
      {
        id: "actions",
        header: () => <span className="sr-only">{t("操作")}</span>,
        cell: ({ row }) => {
          const s = row.original
          return (
            <div className="flex items-center justify-end gap-1">
              {online ? (
                <>
                  {can("online-session-monitor") && s.mode !== "sftp" && (
                    <Button size="sm" variant="ghost" onClick={() => openWindow(monitorPath(s))}>
                      <EyeIcon aria-hidden="true" />
                      {t("监控")}
                    </Button>
                  )}
                  {canParticipants && ee.sessionSharing && <ee.sessionSharing.ParticipantsButton sessionId={s.id} onClick={() => setParticipantsOf(s)} />}
                  {can("online-session-disconnect") && (
                    <Button size="sm" variant="ghost" onClick={() => setPending({ action: "disconnect", rows: [s] })}>
                      <UnplugIcon aria-hidden="true" />
                      {t("断开")}
                    </Button>
                  )}
                </>
              ) : (
                <>
                  <Button
                    size="sm"
                    variant="ghost"
                    disabled={s.recording !== "1"}
                    title={s.recording === "1" ? undefined : s.recordingExpired ? t("录像已超过保留时长，已自动删除") : t("该会话没有录像")}
                    onClick={() => {
                      openWindow(playbackPath(s))
                      if (!s.reviewed) markReviewed.mutate({ ids: [s.id], value: true })
                    }}
                  >
                    <PlayIcon aria-hidden="true" />
                    {t("回放")}
                  </Button>
                  <DropdownMenu>
                    <DropdownMenuTrigger asChild>
                      <Button size="icon-sm" variant="ghost" aria-label={t("更多操作")}>
                        <MoreHorizontalIcon aria-hidden="true" />
                      </Button>
                    </DropdownMenuTrigger>
                    <DropdownMenuContent align="end">
                      {can("offline-session-command") && (isTerminalMode(s.mode) || isDbMode(s.mode)) && (
                        <DropdownMenuItem onSelect={() => setCommandsOf(s)}>
                          <ListIcon aria-hidden="true" />
                          {isDbMode(s.mode)
                            ? t("SQL 记录（{count}）", { count: s.commandCount })
                            : s.commandCount > 0
                              ? t("命令记录（{count}）", { count: s.commandCount })
                              : t("命令记录")}
                        </DropdownMenuItem>
                      )}
                      {ee.sessionSharing && can("offline-session-share-events") && (
                        <DropdownMenuItem onSelect={() => setEventsOf(s)}>
                          <HistoryIcon aria-hidden="true" />
                          {t("协作记录")}
                        </DropdownMenuItem>
                      )}
                      {can("offline-session-recording-download") && s.recording === "1" && (
                        <DropdownMenuItem asChild>
                          <a href={withOrg(`/api/sessions/${encodeURIComponent(s.id)}/recording/download`)} download>
                            <DownloadIcon aria-hidden="true" />
                            {t("下载录像")}
                          </a>
                        </DropdownMenuItem>
                      )}
                      <DropdownMenuItem onSelect={() => markReviewed.mutate({ ids: [s.id], value: !s.reviewed })}>
                        <CheckCheckIcon aria-hidden="true" />
                        {s.reviewed ? t("标记为未审阅") : t("标记为已审阅")}
                      </DropdownMenuItem>
                      {canDelete && (
                        <>
                          <DropdownMenuSeparator />
                          <DropdownMenuItem variant="destructive" onSelect={() => setPending({ action: "delete", rows: [s] })}>
                            <Trash2Icon aria-hidden="true" />
                            {t("删除")}
                          </DropdownMenuItem>
                        </>
                      )}
                    </DropdownMenuContent>
                  </DropdownMenu>
                </>
              )}
            </div>
          )
        },
        size: 170,
      },
    ],
    [online, can, canDelete, markReviewed, canParticipants],
  )

  const table = useTable({
    features: dataGridFeatures,
    columns,
    data: grid.rows,
    getRowId: (r: SessionRow) => r.id,
    enableRowSelection: true,
    ...grid.tableOptions,
  })
  const selected = grid.selected((r) => r.id)

  const confirmText: Record<NonNullable<Pending>["action"], { title: string; desc: string; ok: string }> = {
    disconnect: {
      title: t("断开会话"),
      desc:
        pending?.rows.length === 1
          ? t("确定强制断开该会话？用户会立即掉线。")
          : t("确定强制断开所选的 {count} 个会话？用户会立即掉线。", { count: pending?.rows.length ?? 0 }),
      ok: t("断开"),
    },
    delete: {
      title: t("删除会话"),
      desc:
        pending?.rows.length === 1
          ? t("确定删除该会话记录？录像文件会一并删除，无法恢复。")
          : t("确定删除所选的 {count} 个会话记录？录像文件会一并删除，无法恢复。", { count: pending?.rows.length ?? 0 }),
      ok: t("删除"),
    },
    clear: { title: t("清空历史会话"), desc: t("确定清空全部历史会话及录像？此操作无法恢复。"), ok: t("清空") },
  }
  const c = pending ? confirmText[pending.action] : null

  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        title={online ? t("在线会话") : t("历史会话")}
        description={online ? t("正在进行的运维会话，每 5 秒自动刷新") : t("已结束的会话与录像回放")}
        actions={
          !online && (
            <>
              <Button variant="outline" onClick={() => markReviewed.mutate({ ids: "all", value: true })}>
                <CheckCheckIcon aria-hidden="true" />
                {t("全部标为已审阅")}
              </Button>
              {can("offline-session-clear") && !user?.auditDeleteLocked && (
                <Button variant="outline" onClick={() => setPending({ action: "clear", rows: [] })}>
                  <Trash2Icon aria-hidden="true" />
                  {t("清空")}
                </Button>
              )}
            </>
          )
        }
      />
      <GridPanel
        table={table}
        total={grid.total}
        isLoading={grid.isLoading}
        error={grid.query.error}
        onRetry={() => void grid.query.refetch()}
        emptyMessage={online ? t("当前没有在线会话") : t("没有符合条件的历史会话")}
        toolbar={
          <>
            <Select
              value={protocol}
              onValueChange={(v) => {
                setProtocol(v)
                grid.resetPage()
              }}
            >
              <SelectTrigger className="sm:w-40" aria-label={t("协议")}>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value={ALL}>{t("全部协议")}</SelectItem>
                {PROTOCOLS.map((p) => (
                  <SelectItem key={p.value} value={p.value}>
                    {p.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            {!online && (
              <Select
                value={reviewed}
                onValueChange={(v) => {
                  setReviewed(v)
                  grid.resetPage()
                }}
              >
                <SelectTrigger className="sm:w-40" aria-label={t("审阅状态")}>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value={ALL}>{t("全部状态")}</SelectItem>
                  <SelectItem value="false">{t("未审阅")}</SelectItem>
                  <SelectItem value="true">{t("已审阅")}</SelectItem>
                </SelectContent>
              </Select>
            )}
            {selected.length > 0 && (online ? can("online-session-disconnect") : canDelete) && (
              <Button
                variant="outline"
                className="sm:ml-auto"
                onClick={() => setPending({ action: online ? "disconnect" : "delete", rows: selected })}
              >
                {online ? <UnplugIcon aria-hidden="true" /> : <Trash2Icon aria-hidden="true" />}
                {online ? t("断开所选（{count}）", { count: selected.length }) : t("删除所选（{count}）", { count: selected.length })}
              </Button>
            )}
          </>
        }
      />
      <ConfirmDialog
        open={pending !== null}
        onOpenChange={(o) => !o && setPending(null)}
        title={c?.title ?? ""}
        description={c?.desc ?? ""}
        confirmText={c?.ok}
        pending={act.isPending}
        onConfirm={() => pending && act.mutate(pending)}
      />
      {participantsOf && ee.sessionSharing && (
        <ee.sessionSharing.ParticipantsSheet
          session={{ id: participantsOf.id, title: `${participantsOf.creatorName || t("已删除的用户")} → ${participantsOf.assetName || t("已删除的资产")}` }}
          canKick
          onOpenChange={(o) => !o && setParticipantsOf(null)}
        />
      )}
      {eventsOf && ee.sessionSharing && (
        <ee.sessionSharing.ShareEventsSheet
          session={{ id: eventsOf.id, title: `${eventsOf.creatorName || t("已删除的用户")} → ${eventsOf.assetName || t("已删除的资产")} · ${blankTime(eventsOf.connectedTime)}` }}
          onOpenChange={(o) => !o && setEventsOf(null)}
        />
      )}
      {commandsOf && isDbMode(commandsOf.mode) && (
        <DbStatementsSheet
          session={{
            id: commandsOf.id,
            title: `${commandsOf.creatorName || t("已删除的用户")} → ${commandsOf.assetName || t("已删除的资产")} · ${blankTime(commandsOf.connectedTime)}`,
          }}
          onOpenChange={(o) => !o && setCommandsOf(null)}
        />
      )}
      {commandsOf && !isDbMode(commandsOf.mode) && (
        <SessionCommandsSheet
          session={{
            id: commandsOf.id,
            title: `${commandsOf.creatorName || t("已删除的用户")} → ${commandsOf.assetName || t("已删除的资产")} · ${blankTime(commandsOf.connectedTime)}`,
          }}
          onOpenChange={(o) => !o && setCommandsOf(null)}
        />
      )}
    </div>
  )
}
