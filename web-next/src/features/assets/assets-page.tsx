// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { useMemo, useRef, useState } from "react"
import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { type ColumnDef, type PaginationState, type RowSelectionState, type SortingState, useTable } from "@tanstack/react-table"
import {
  ActivityIcon,
  CopyIcon,
  DownloadIcon,
  AlertCircleIcon,
  MoreHorizontalIcon,
  KeyRoundIcon,
  PencilIcon,
  UploadIcon,
  UserRoundCogIcon,
  UsersRoundIcon,
  PlugIcon,
  PlugZapIcon,
  PlusIcon,
  SearchIcon,
  Trash2Icon,
  UsersIcon,
} from "lucide-react"
import { toast } from "sonner"

import { ConfirmDialog } from "@/components/confirm-dialog"
import { HostKeyDialog } from "@/components/host-key-dialog"

import { Alert, AlertAction, AlertDescription } from "@/components/reui/alert"
import { Badge } from "@/components/reui/badge"
import { DataGrid, DataGridContainer, dataGridFeatures, type DataGridFeatures } from "@/components/reui/data-grid/data-grid"
import { DataGridColumnHeader } from "@/components/reui/data-grid/data-grid-column-header"
import { DataGridPagination } from "@/components/reui/data-grid/data-grid-pagination"
import { DataGridScrollArea } from "@/components/reui/data-grid/data-grid-scroll-area"
import { DataGridTable, DataGridTableRowSelect, DataGridTableRowSelectAll } from "@/components/reui/data-grid/data-grid-table"
import { Frame, FramePanel } from "@/components/reui/frame"
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog"
import { ChangeOwnerDialog } from "@/components/change-owner-dialog"
import { Button } from "@/components/ui/button"
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import { InputGroup, InputGroupAddon, InputGroupInput } from "@/components/ui/input-group"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Spinner } from "@/components/ui/spinner"
import { accessPath } from "@/features/access/session-api"
import { useAuth } from "@/features/auth/auth-context"
import { LicenseNotice } from "@/features/settings/license-notice"
import { useLicense } from "@/features/settings/use-license"
import { AuthorisedSheet, type AuthorisedSubject } from "@/features/authorised/authorised-sheet"
import { AssetAccountsSheet } from "./asset-accounts-sheet"
import { NodeTreePanel } from "./node-tree-panel"
import { dataGridZh } from "@/lib/data-grid-i18n"
import { t, translateMessage } from "@/lib/i18n"
import { api } from "@/lib/api"
import { useListQuery } from "@/lib/use-list-query"
import { assetApi, isDatabase, PROTOCOLS, type AssetRow } from "./asset-api"
import { NativeAccessDialog } from "@/features/database/native-access-dialog"
import { AssetFormSheet } from "./asset-form-sheet"

const ALL = "all"

// 前端列 ID → 后端排序字段（后端只接受白名单字段）
const SORT_FIELDS: Record<string, string> = {
  name: "name",
  protocol: "protocol",
  ip: "ip",
  active: "active",
  lastAccessTime: "lastAccessTime",
}

function formatTime(value: string) {
  return value && !value.startsWith("0001") ? value : "—"
}

function openAccess(asset: AssetRow) {
  window.open(accessPath(asset), "_blank", "noopener")
}

/** POST /assets/import 的返回：data 的键是 CSV 行号（从 0 开始） */
type ImportResult = {
  successCount: number
  errorCount: number
  data: Record<string, string>
}

// 列顺序与后端 AssetImportEndpoint 一致；无表头，标签用 | 分隔
const CSV_SAMPLE =
  "web-01,ssh,192.168.1.10,22,root,password,,,示例主机,linux|web\n" +
  "win-01,rdp,192.168.1.20,3389,administrator,password,,,示例桌面,windows\n"

function downloadSample() {
  const url = URL.createObjectURL(
    new Blob([String.fromCharCode(0xfeff) + CSV_SAMPLE], {
      type: "text/csv;charset=utf-8",
    }),
  )
  const a = document.createElement("a")
  a.href = url
  a.download = "assets-sample.csv"
  a.click()
  URL.revokeObjectURL(url)
}

export function AssetsPage() {
  const queryClient = useQueryClient()
  const [pagination, setPagination] = useState<PaginationState>({
    pageIndex: 0,
    pageSize: 10,
  })
  const [sorting, setSorting] = useState<SortingState>([])
  const [rowSelection, setRowSelection] = useState<RowSelectionState>({})
  const list = useListQuery("q")
  const keyword = list.draft
  const protocolParam = list.params.get("protocol")
  const protocol = PROTOCOLS.some((p) => p.value === protocolParam) ? (protocolParam as string) : ALL
  const nodeId = list.params.get("node") ?? ""
  const [formOpen, setFormOpen] = useState(false)
  const [editingId, setEditingId] = useState<string | null>(null)
  const [copying, setCopying] = useState(false)
  const [owning, setOwning] = useState<AssetRow | null>(null)
  const [importResult, setImportResult] = useState<ImportResult | null>(null)
  const fileRef = useRef<HTMLInputElement>(null)
  const [authorising, setAuthorising] = useState<AuthorisedSubject | null>(null)
  const [accountsOf, setAccountsOf] = useState<AssetRow | null>(null)
  const [nativeOf, setNativeOf] = useState<AssetRow | null>(null)
  const { can } = useAuth()
  const lic = useLicense()
  const [pendingDelete, setPendingDelete] = useState<AssetRow[] | null>(null)
  const [pendingHostKey, setPendingHostKey] = useState<AssetRow | null>(null)
  const [viewingHostKey, setViewingHostKey] = useState<AssetRow | null>(null)
  const name = list.committed
  const filterKey = `${name}\0${protocol}\0${nodeId}`
  const [seenFilter, setSeenFilter] = useState(filterKey)
  if (seenFilter !== filterKey) {
    setSeenFilter(filterKey)
    if (pagination.pageIndex !== 0) setPagination((p) => ({ ...p, pageIndex: 0 }))
  }

  const sort = sorting[0]
  const { data, isLoading, isFetching, isError, error, refetch, isPlaceholderData } = useQuery({
    queryKey: ["assets", pagination, sort, name, protocol, nodeId],
    queryFn: ({ signal }) =>
      assetApi.paging(
        {
          pageIndex: pagination.pageIndex + 1,
          pageSize: pagination.pageSize,
          keyword: name || undefined,
          protocol: protocol === ALL ? undefined : protocol,
          nodeId: nodeId || undefined,
          field: sort ? SORT_FIELDS[sort.id] : undefined,
          order: sort ? (sort.desc ? "descend" : "ascend") : undefined,
        },
        signal,
      ),
    placeholderData: keepPreviousData,
  })

  const rows = data?.items ?? []
  const total = data?.total ?? 0
  // 删光最后一页后退回到实际存在的最后一页
  const lastPage = Math.max(0, Math.ceil(total / pagination.pageSize) - 1)
  if (data && !isPlaceholderData && pagination.pageIndex > lastPage) {
    setPagination((p) => ({ ...p, pageIndex: lastPage }))
  }

  const importCsv = useMutation({
    mutationFn: (file: File) => {
      const body = new FormData()
      body.append("file", file)
      return api.post<ImportResult>("/assets/import", body)
    },
    onSuccess: (res) => {
      void queryClient.invalidateQueries({ queryKey: ["assets"] })
      void queryClient.invalidateQueries({ queryKey: ["license"] })
      if (res.errorCount === 0) toast.success(t("已导入 {count} 个资产", { count: res.successCount }))
      else setImportResult(res)
    },
    onError: (e) => toast.error(e instanceof Error ? e.message : t("导入失败")),
  })

  const tcping = useMutation({
    mutationFn: (asset: AssetRow) => assetApi.tcping(asset.id),
    onSuccess: (res, asset) => {
      if (res.active) toast.success(t("{name} 可以访问", { name: asset.name }))
      else toast.error(res.message ? t("{name} 无法访问：{message}", { name: asset.name, message: translateMessage(res.message) }) : t("{name} 无法访问", { name: asset.name }))
      void queryClient.invalidateQueries({ queryKey: ["assets"] })
    },
    onError: (e) => toast.error(e instanceof Error ? e.message : t("检测失败")),
  })

  const resetHostKey = useMutation({
    mutationFn: (asset: AssetRow) => assetApi.resetHostKey(asset.id),
    onSuccess: (_, asset) => {
      toast.success(t("已重置 {name} 的主机密钥，下次连接时重新记录", { name: asset.name }))
      setPendingHostKey(null)
      void queryClient.invalidateQueries({ queryKey: ["asset-host-key", asset.id] })
    },
    onError: (e) => toast.error(e instanceof Error ? e.message : t("重置失败")),
  })

  const remove = useMutation({
    mutationFn: (assets: AssetRow[]) => assetApi.remove(assets.map((a) => a.id)),
    onSuccess: (_, assets) => {
      toast.success(t("已删除 {count} 个资产", { count: assets.length }))
      setRowSelection({})
      setPendingDelete(null)
      void queryClient.invalidateQueries({ queryKey: ["assets"] })
      void queryClient.invalidateQueries({ queryKey: ["license"] })
    },
    onError: (e) => toast.error(e instanceof Error ? e.message : t("删除失败")),
  })

  const columns = useMemo<ColumnDef<DataGridFeatures, AssetRow>[]>(
    () => [
      {
        id: "select",
        header: () => <DataGridTableRowSelectAll />,
        cell: ({ row }) => <DataGridTableRowSelect row={row} />,
        enableSorting: false,
        size: 36,
      },
      {
        accessorKey: "name",
        id: "name",
        header: ({ column }) => <DataGridColumnHeader column={column} title={t("名称")} />,
        cell: ({ row }) => (
          <div className="flex min-w-0 flex-col gap-0.5">
            <span className="text-foreground truncate font-medium">{row.original.name}</span>
            {row.original.description && row.original.description !== "-" && (
              <span className="text-muted-foreground truncate text-xs">{row.original.description}</span>
            )}
          </div>
        ),
        size: 240,
        enableSorting: true,
      },
      {
        accessorKey: "protocol",
        id: "protocol",
        header: ({ column }) => <DataGridColumnHeader column={column} title={t("协议")} />,
        cell: ({ row }) => (
          <Badge variant="info-light" size="sm">
            {row.original.protocol.toUpperCase()}
          </Badge>
        ),
        size: 100,
        enableSorting: true,
      },
      {
        accessorKey: "ip",
        id: "ip",
        header: ({ column }) => <DataGridColumnHeader column={column} title={t("网络地址")} />,
        cell: ({ row }) => (
          <span className="font-mono text-xs tabular-nums">
            {row.original.ip}:{row.original.port}
          </span>
        ),
        size: 180,
        enableSorting: true,
      },
      {
        accessorKey: "active",
        id: "active",
        header: ({ column }) => <DataGridColumnHeader column={column} title={t("状态")} />,
        cell: ({ row }) =>
          row.original.active ? (
            <Badge variant="success-light" size="sm">
              {t("在线")}
            </Badge>
          ) : (
            <Badge variant="destructive-light" size="sm" title={row.original.activeMessage || undefined}>
              {t("离线")}
            </Badge>
          ),
        size: 90,
        enableSorting: true,
      },
      {
        accessorKey: "ownerName",
        id: "ownerName",
        header: t("所有者"),
        cell: ({ row }) => row.original.ownerName || "—",
        size: 120,
        enableSorting: false,
      },
      {
        accessorKey: "lastAccessTime",
        id: "lastAccessTime",
        header: ({ column }) => <DataGridColumnHeader column={column} title={t("最后接入")} />,
        cell: ({ row }) => (
          <span className="text-muted-foreground text-xs tabular-nums">{formatTime(row.original.lastAccessTime)}</span>
        ),
        size: 170,
        enableSorting: true,
      },
      {
        id: "actions",
        header: () => <span className="sr-only">{t("操作")}</span>,
        cell: ({ row }) => (
          <div className="flex items-center justify-end gap-1">
            <Button size="sm" variant="ghost" onClick={() => openAccess(row.original)}>
              <PlugZapIcon aria-hidden="true" />
              {t("接入")}
            </Button>
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button size="icon-sm" variant="ghost" aria-label={t("{name} 的更多操作", { name: row.original.name })}>
                  <MoreHorizontalIcon aria-hidden="true" />
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end">
                <DropdownMenuItem
                  onSelect={() => {
                    setEditingId(row.original.id)
                    setCopying(false)
                    setFormOpen(true)
                  }}
                >
                  <PencilIcon aria-hidden="true" />
                  {t("编辑")}
                </DropdownMenuItem>
                {can("asset-copy") && (
                  <DropdownMenuItem
                    onSelect={() => {
                      setEditingId(row.original.id)
                      setCopying(true)
                      setFormOpen(true)
                    }}
                  >
                    <CopyIcon aria-hidden="true" />
                    {t("复制")}
                  </DropdownMenuItem>
                )}
                {can("asset-account") && row.original.protocol !== "kubernetes" && (
                  <DropdownMenuItem onSelect={() => setAccountsOf(row.original)}>
                    <UsersRoundIcon aria-hidden="true" />
                    {t("账号管理")}
                  </DropdownMenuItem>
                )}
                {can("asset-change-owner") && (
                  <DropdownMenuItem onSelect={() => setOwning(row.original)}>
                    <UserRoundCogIcon aria-hidden="true" />
                    {t("更换所有者")}
                  </DropdownMenuItem>
                )}
                {isDatabase(row.original.protocol) && (
                  <DropdownMenuItem onSelect={() => setNativeOf(row.original)}>
                    <PlugIcon aria-hidden="true" />
                    {t("客户端连接")}
                  </DropdownMenuItem>
                )}
                <DropdownMenuItem onSelect={() => tcping.mutate(row.original)}>
                  <ActivityIcon aria-hidden="true" />
                  {t("连通性测试")}
                </DropdownMenuItem>
                {can("asset-edit") && row.original.protocol === "ssh" && (
                  <DropdownMenuItem onSelect={() => setViewingHostKey(row.original)}>
                    <KeyRoundIcon aria-hidden="true" />
                    {t("主机密钥")}
                  </DropdownMenuItem>
                )}
                {can("asset-detail") && (
                  <DropdownMenuItem
                    onSelect={() =>
                      setAuthorising({
                        kind: "asset",
                        id: row.original.id,
                        name: row.original.name,
                      })
                    }
                  >
                    <UsersIcon aria-hidden="true" />
                    {t("授权")}
                  </DropdownMenuItem>
                )}
                <DropdownMenuSeparator />
                <DropdownMenuItem variant="destructive" onSelect={() => setPendingDelete([row.original])}>
                  <Trash2Icon aria-hidden="true" />
                  {t("删除")}
                </DropdownMenuItem>
              </DropdownMenuContent>
            </DropdownMenu>
          </div>
        ),
        enableSorting: false,
        size: 140,
      },
    ],
    [tcping, can],
  )

  const table = useTable({
    features: dataGridFeatures,
    columns,
    data: rows,
    rowCount: total,
    getRowId: (row: AssetRow) => row.id,
    state: { pagination, sorting, rowSelection },
    manualPagination: true,
    manualSorting: true,
    enableRowSelection: true,
    onRowSelectionChange: setRowSelection,
    onPaginationChange: setPagination,
    onSortingChange: (updater) => {
      setSorting(updater)
      setPagination((p) => ({ ...p, pageIndex: 0 }))
    },
  })

  const selected = rows.filter((r) => rowSelection[r.id])

  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <h1 className="text-lg font-semibold tracking-tight">{t("资产管理")}</h1>
        <div className="flex items-center gap-2">
          {can("asset-import") && (
            <>
              <input
                ref={fileRef}
                type="file"
                accept=".csv,text/csv"
                className="hidden"
                onChange={(e) => {
                  const file = e.target.files?.[0]
                  e.target.value = ""
                  if (file) importCsv.mutate(file)
                }}
              />
              <DropdownMenu>
                <DropdownMenuTrigger asChild>
                  <Button variant="outline" disabled={importCsv.isPending}>
                    {importCsv.isPending ? <Spinner /> : <UploadIcon aria-hidden="true" />}
                    {t("导入")}
                  </Button>
                </DropdownMenuTrigger>
                <DropdownMenuContent align="end">
                  <DropdownMenuItem onSelect={() => fileRef.current?.click()}>
                    <UploadIcon aria-hidden="true" />
                    {t("从 CSV 文件导入")}
                  </DropdownMenuItem>
                  <DropdownMenuItem onSelect={downloadSample}>
                    <DownloadIcon aria-hidden="true" />
                    {t("下载 CSV 模板")}
                  </DropdownMenuItem>
                </DropdownMenuContent>
              </DropdownMenu>
            </>
          )}
          <Button
            onClick={() => {
              setEditingId(null)
              setCopying(false)
              setFormOpen(true)
            }}
          >
            <PlusIcon aria-hidden="true" />
            {t("新建资产")}
          </Button>
        </div>
      </div>

      {lic.assetsOver && lic.status && (
        <LicenseNotice>
          {t("资产数超出授权数量（{used} / {max}），使用不受影响，续费时请按实际数量增购。", {
            used: lic.status.usage.assets,
            max: lic.status.maxAssets,
          })}
        </LicenseNotice>
      )}

      <div className="flex flex-col gap-4 lg:flex-row lg:items-start">
      <NodeTreePanel
        className="shrink-0 lg:w-60"
        selected={nodeId}
        onSelect={(id) => list.setParam("node", id)}
      />
      <Frame className="min-w-0 flex-1">
        <FramePanel className="flex flex-col gap-4">
          <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
            <InputGroup className="sm:max-w-xs">
              <InputGroupAddon>
                <SearchIcon aria-hidden="true" />
              </InputGroupAddon>
              <InputGroupInput
                placeholder={t("搜索名称或地址")}
                aria-label={t("搜索名称或地址")}
                value={keyword}
                onChange={(e) => list.setDraft(e.target.value)}
              />
            </InputGroup>
            <Select
              value={protocol}
              onValueChange={(v) => list.setParam("protocol", v, ALL)}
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
            {selected.length > 0 && (
              <Button variant="outline" className="sm:ml-auto" onClick={() => setPendingDelete(selected)}>
                <Trash2Icon aria-hidden="true" />
                {t("删除所选（{count}）", { count: selected.length })}
              </Button>
            )}
          </div>

          {isError ? (
            <Alert variant="destructive">
              <AlertCircleIcon aria-hidden="true" />
              <AlertDescription>{error instanceof Error ? error.message : t("加载失败")}</AlertDescription>
              <AlertAction>
                <Button size="sm" variant="outline" onClick={() => void refetch()}>
                  {t("重试")}
                </Button>
              </AlertAction>
            </Alert>
          ) : (
            <DataGrid
              table={table}
              recordCount={total}
              isLoading={isLoading || (isFetching && rows.length === 0)}
              emptyMessage={
                name || protocol !== ALL || nodeId
                  ? t("没有符合条件的资产")
                  : t("还没有资产，点击右上角新建")
              }
              i18n={dataGridZh}
              tableLayout={{ headerSticky: true }}
            >
              <div className="flex w-full flex-col gap-2.5">
                <DataGridContainer>
                  <DataGridScrollArea>
                    <DataGridTable />
                  </DataGridScrollArea>
                </DataGridContainer>
                <DataGridPagination />
              </div>
            </DataGrid>
          )}
        </FramePanel>
      </Frame>
      </div>

      <AssetFormSheet open={formOpen} onOpenChange={setFormOpen} assetId={editingId} copy={copying} />
      {owning && (
        <ChangeOwnerDialog
          resource="assets"
          item={owning}
          onOpenChange={(o) => !o && setOwning(null)}
          onChanged={() => void queryClient.invalidateQueries({ queryKey: ["assets"] })}
        />
      )}
      <Dialog open={importResult !== null} onOpenChange={(o) => !o && setImportResult(null)}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t("导入完成")}</DialogTitle>
            <DialogDescription>
              {t("成功 {success} 个，失败 {failed} 个。", {
                success: importResult?.successCount ?? 0,
                failed: importResult?.errorCount ?? 0,
              })}
            </DialogDescription>
          </DialogHeader>
          <ul className="max-h-64 overflow-y-auto text-sm">
            {Object.entries(importResult?.data ?? {})
              .sort(([a], [b]) => Number(a) - Number(b))
              .map(([line, msg]) => (
                <li key={line} className="flex gap-3 border-b py-1.5 last:border-0">
                  <span className="text-muted-foreground shrink-0 tabular-nums">{t("第 {line} 行", { line: Number(line) + 1 })}</span>
                  <span className="min-w-0 break-words">{translateMessage(String(msg))}</span>
                </li>
              ))}
          </ul>
          <DialogFooter>
            <Button onClick={() => setImportResult(null)}>{t("知道了")}</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
      <AuthorisedSheet subject={authorising} onOpenChange={(o) => !o && setAuthorising(null)} />
      <AssetAccountsSheet asset={accountsOf} onOpenChange={(o) => !o && setAccountsOf(null)} />
      {nativeOf && <NativeAccessDialog asset={nativeOf} onOpenChange={(o) => !o && setNativeOf(null)} />}

      <HostKeyDialog
        name={viewingHostKey?.name ?? null}
        queryKey={["asset-host-key", viewingHostKey?.id]}
        load={() => assetApi.hostKey(viewingHostKey!.id)}
        onReset={() => setPendingHostKey(viewingHostKey)}
        onOpenChange={(o) => !o && setViewingHostKey(null)}
      />
      <ConfirmDialog
        open={pendingHostKey !== null}
        onOpenChange={(o) => !o && setPendingHostKey(null)}
        title={t("重置主机密钥")}
        description={t("确定重置「{name}」的 SSH 主机密钥？只在确认目标机已重装或更换了密钥时操作：重置后下次连接会信任当时收到的密钥。", { name: pendingHostKey?.name ?? "" })}
        confirmText={t("重置")}
        pending={resetHostKey.isPending}
        onConfirm={() => pendingHostKey && resetHostKey.mutate(pendingHostKey)}
      />
      <AlertDialog open={pendingDelete !== null} onOpenChange={(o) => !o && setPendingDelete(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("删除资产")}</AlertDialogTitle>
            <AlertDialogDescription>
              {pendingDelete?.length === 1
                ? t("确定删除「{name}」？其授权关系会一并删除，无法恢复。", { name: pendingDelete[0].name })
                : t("确定删除所选的 {count} 个资产？其授权关系会一并删除，无法恢复。", { count: pendingDelete?.length ?? 0 })}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t("取消")}</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              disabled={remove.isPending}
              onClick={(e) => {
                e.preventDefault()
                if (pendingDelete) remove.mutate(pendingDelete)
              }}
            >
              {t("删除")}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  )
}
