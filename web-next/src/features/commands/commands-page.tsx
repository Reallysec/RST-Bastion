// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { useEffect, useMemo, useState } from "react"
import { useForm } from "react-hook-form"
import { zodResolver } from "@hookform/resolvers/zod"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { type ColumnDef, useTable } from "@tanstack/react-table"
import { MoreHorizontalIcon, PencilIcon, PlayIcon, PlusIcon, Trash2Icon, UserRoundCogIcon } from "lucide-react"
import { toast } from "sonner"
import { z } from "zod"

import { ChangeOwnerDialog } from "@/components/change-owner-dialog"
import { ConfirmDialog } from "@/components/confirm-dialog"
import { GridPanel } from "@/components/grid-panel"
import { MultiSelect } from "@/components/multi-select"
import { PageHeader } from "@/components/page-header"
import { SearchInput } from "@/components/search-input"
import { dataGridFeatures, type DataGridFeatures } from "@/components/reui/data-grid/data-grid"
import { DataGridColumnHeader } from "@/components/reui/data-grid/data-grid-column-header"
import { DataGridTableRowSelect, DataGridTableRowSelectAll } from "@/components/reui/data-grid/data-grid-table"
import { Button } from "@/components/ui/button"
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import { Field, FieldDescription, FieldError, FieldGroup, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { Sheet, SheetContent, SheetDescription, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet"
import { Skeleton } from "@/components/ui/skeleton"
import { Spinner } from "@/components/ui/spinner"
import { Textarea } from "@/components/ui/textarea"
import { useAuth } from "@/features/auth/auth-context"
import { api, type Page } from "@/lib/api"
import { t } from "@/lib/i18n"
import { useDebouncedValue } from "@/lib/use-debounced-value"
import { useServerGrid } from "@/lib/use-server-grid"

type CommandRow = { id: string; name: string; content: string; created: string; owner: string; ownerName: string }

/** admin：管理员管理全部指令（/commands）；worker：普通用户只管理自己的指令（/worker/commands） */
export type CommandScope = "admin" | "worker"

function commandApiFor(scope: CommandScope) {
  const base = scope === "worker" ? "/worker/commands" : "/commands"
  return {
    paging: (q: Record<string, string | number | undefined>, signal?: AbortSignal) => api.get<Page<CommandRow>>(`${base}/paging`, q, signal),
    get: (id: string) => api.get<CommandRow>(`${base}/${id}`),
    create: (v: unknown) => api.post<unknown>(base, v),
    update: (id: string, v: unknown) => api.put<null>(`${base}/${id}`, v),
    remove: (ids: string[]) => api.del<null>(`${base}/${ids.map(encodeURIComponent).join(",")}`),
  }
}

/** 可执行批量指令的 SSH 资产：管理员为全部，普通用户为被授权的 */
async function sshAssetsFor(scope: CommandScope) {
  if (scope === "admin") return api.get<{ id: string; name: string }[]>("/assets", { protocol: "ssh" })
  const page = await api.get<Page<{ id: string; name: string }>>("/worker/assets/paging", { protocol: "ssh", pageIndex: 1, pageSize: 1000 })
  return page.items
}

const schema = z.object({
  name: z.string().trim().min(1, t("请输入名称")).max(200),
  content: z.string().trim().min(1, t("请输入指令内容")),
})
type FormValues = z.infer<typeof schema>

function CommandFormSheet({
  scope,
  open,
  onOpenChange,
  id,
}: {
  scope: CommandScope
  open: boolean
  onOpenChange: (o: boolean) => void
  id: string | null
}) {
  const queryClient = useQueryClient()
  const commandApi = commandApiFor(scope)
  const editing = Boolean(id)
  const detail = useQuery({ queryKey: ["command", scope, id], queryFn: () => commandApi.get(id as string), enabled: open && editing })
  const { register, handleSubmit, reset, formState } = useForm<FormValues>({
    resolver: zodResolver(schema),
    defaultValues: { name: "", content: "" },
  })
  useEffect(() => {
    if (!open) return
    if (!editing) reset({ name: "", content: "" })
    else if (detail.data) reset({ name: detail.data.name, content: detail.data.content })
  }, [open, editing, detail.data, reset])

  const save = useMutation({
    mutationFn: (v: FormValues) => (editing ? commandApi.update(id as string, v) : commandApi.create(v)),
    onSuccess: () => {
      toast.success(editing ? t("指令已更新") : t("指令已创建"))
      void queryClient.invalidateQueries({ queryKey: ["commands"] })
      void queryClient.invalidateQueries({ queryKey: ["command", scope, id] })
      onOpenChange(false)
    },
    onError: (e) => toast.error(e instanceof Error ? e.message : t("保存失败")),
  })
  const loading = editing && detail.isLoading

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent className="w-full gap-0 sm:max-w-lg">
        <SheetHeader>
          <SheetTitle>{editing ? t("编辑指令") : t("新建指令")}</SheetTitle>
          <SheetDescription>{t("一行一条命令，批量执行时会在每台主机上依次发送。")}</SheetDescription>
        </SheetHeader>
        {loading ? (
          <div className="flex flex-col gap-4 p-4">
            <Skeleton className="h-9 w-full" />
            <Skeleton className="h-40 w-full" />
          </div>
        ) : (
          <form id="command-form" className="min-h-0 flex-1 overflow-y-auto px-4 pb-4" onSubmit={handleSubmit((v) => save.mutate(v))}>
            <FieldGroup className="gap-4">
              <Field data-invalid={!!formState.errors.name}>
                <FieldLabel htmlFor="cmd-name">{t("名称")}</FieldLabel>
                <Input id="cmd-name" {...register("name")} aria-invalid={!!formState.errors.name} />
                <FieldError errors={[formState.errors.name]} />
              </Field>
              <Field data-invalid={!!formState.errors.content}>
                <FieldLabel htmlFor="cmd-content">{t("指令内容")}</FieldLabel>
                <Textarea
                  id="cmd-content"
                  rows={12}
                  spellCheck={false}
                  className="font-mono text-xs"
                  placeholder={"df -h\nfree -m\nuptime"}
                  {...register("content")}
                  aria-invalid={!!formState.errors.content}
                />
                <FieldError errors={[formState.errors.content]} />
              </Field>
            </FieldGroup>
          </form>
        )}
        <SheetFooter className="flex-row justify-end border-t">
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            {t("取消")}
          </Button>
          <Button type="submit" form="command-form" disabled={save.isPending || loading}>
            {save.isPending && <Spinner />}
            {t("保存")}
          </Button>
        </SheetFooter>
      </SheetContent>
    </Sheet>
  )
}

/** 选择 SSH 资产后在新窗口打开批量执行页 */
function ExecuteDialog({ scope, command, onOpenChange }: { scope: CommandScope; command: CommandRow; onOpenChange: (o: boolean) => void }) {
  const [assetIds, setAssetIds] = useState<string[]>([])
  const assets = useQuery({
    queryKey: ["exec-assets", scope],
    queryFn: () => sshAssetsFor(scope),
  })
  const options = (assets.data ?? []).map((a) => ({ value: a.id, label: a.name }))
  const run = () => {
    const names = Object.fromEntries(options.map((o) => [o.value, o.label]))
    const params = new URLSearchParams({
      commandId: command.id,
      ...(scope === "worker" ? { source: "worker" } : {}),
      assets: JSON.stringify(assetIds.map((id) => ({ id, name: names[id] ?? id }))),
    })
    window.open(`/ops/batch-exec?${params}`, "_blank", "noopener")
    onOpenChange(false)
  }
  return (
    <Dialog open onOpenChange={onOpenChange}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{t("执行「{name}」", { name: command.name })}</DialogTitle>
          <DialogDescription>{t("为每台主机建立一个 SSH 会话并依次发送指令，会话会被录像审计。")}</DialogDescription>
        </DialogHeader>
        <Field>
          <FieldLabel htmlFor="exec-assets">{t("目标主机")}</FieldLabel>
          <MultiSelect
            id="exec-assets"
            options={options}
            value={assetIds}
            onChange={setAssetIds}
            loading={assets.isLoading}
            placeholder={t("选择 SSH 资产")}
            emptyText={t("没有可用的 SSH 资产")}
          />
          <FieldDescription>{t("建议一次不超过 9 台。")}</FieldDescription>
        </Field>
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            {t("取消")}
          </Button>
          <Button disabled={assetIds.length === 0} onClick={run}>
            <PlayIcon aria-hidden="true" />
            {t("执行")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

export function CommandsPage({ scope = "admin" }: { scope?: CommandScope }) {
  const queryClient = useQueryClient()
  const auth = useAuth()
  const commandApi = commandApiFor(scope)
  // 普通用户对自己的指令拥有全部操作权限（后端按所有者校验）
  const can = useMemo(() => (scope === "worker" ? () => true : auth.can), [scope, auth.can])
  const [keyword, setKeyword] = useState("")
  const name = useDebouncedValue(keyword, 300)
  const [formOpen, setFormOpen] = useState(false)
  const [editingId, setEditingId] = useState<string | null>(null)
  const [executing, setExecuting] = useState<CommandRow | null>(null)
  const [owning, setOwning] = useState<CommandRow | null>(null)
  const [pendingDelete, setPendingDelete] = useState<CommandRow[] | null>(null)

  const grid = useServerGrid<CommandRow>({
    key: ["commands", scope, name],
    fetch: (p, signal) => commandApi.paging({ ...p, name }, signal),
    sortFields: { name: "name", created: "created" },
  })
  const remove = useMutation({
    mutationFn: (rows: CommandRow[]) => commandApi.remove(rows.map((r) => r.id)),
    onSuccess: (_, rows) => {
      toast.success(t("已删除 {count} 条指令", { count: rows.length }))
      grid.setRowSelection({})
      setPendingDelete(null)
      void queryClient.invalidateQueries({ queryKey: ["commands"] })
    },
    onError: (e) => toast.error(e instanceof Error ? e.message : t("删除失败")),
  })

  const columns = useMemo<ColumnDef<DataGridFeatures, CommandRow>[]>(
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
        cell: ({ row }) => <span className="font-medium">{row.original.name}</span>,
        size: 200,
      },
      {
        accessorKey: "content",
        id: "content",
        header: t("指令"),
        cell: ({ row }) => (
          <span className="text-muted-foreground block truncate font-mono text-xs" title={row.original.content}>
            {row.original.content.split("\n").filter(Boolean).join(" ; ")}
          </span>
        ),
        enableSorting: false,
        size: 360,
      },
      ...(scope === "admin"
        ? [{ accessorKey: "ownerName", id: "ownerName", header: t("所有者"), enableSorting: false, size: 110 } as ColumnDef<DataGridFeatures, CommandRow>]
        : []),
      {
        accessorKey: "created",
        id: "created",
        header: ({ column }) => <DataGridColumnHeader column={column} title={t("创建时间")} />,
        cell: ({ row }) => <span className="text-muted-foreground text-xs tabular-nums">{row.original.created}</span>,
        size: 160,
      },
      {
        id: "actions",
        header: () => <span className="sr-only">{t("操作")}</span>,
        cell: ({ row }) => (
          <div className="flex justify-end gap-1">
            {can("command-exec") && (
              <Button size="sm" variant="ghost" onClick={() => setExecuting(row.original)}>
                <PlayIcon aria-hidden="true" />
                {t("执行")}
              </Button>
            )}
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button size="icon-sm" variant="ghost" aria-label={t("{name} 的更多操作", { name: row.original.name })}>
                  <MoreHorizontalIcon aria-hidden="true" />
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end">
                {can("command-edit") && (
                  <DropdownMenuItem
                    onSelect={() => {
                      setEditingId(row.original.id)
                      setFormOpen(true)
                    }}
                  >
                    <PencilIcon aria-hidden="true" />
                    {t("编辑")}
                  </DropdownMenuItem>
                )}
                {scope === "admin" && can("command-change-owner") && (
                  <DropdownMenuItem onSelect={() => setOwning(row.original)}>
                    <UserRoundCogIcon aria-hidden="true" />
                    {t("更换所有者")}
                  </DropdownMenuItem>
                )}
                {can("command-del") && (
                  <>
                    <DropdownMenuSeparator />
                    <DropdownMenuItem variant="destructive" onSelect={() => setPendingDelete([row.original])}>
                      <Trash2Icon aria-hidden="true" />
                      {t("删除")}
                    </DropdownMenuItem>
                  </>
                )}
              </DropdownMenuContent>
            </DropdownMenu>
          </div>
        ),
        enableSorting: false,
        size: 120,
      },
    ],
    [can, scope]
  )

  const table = useTable({
    features: dataGridFeatures,
    columns,
    data: grid.rows,
    getRowId: (r: CommandRow) => r.id,
    enableRowSelection: true,
    ...grid.tableOptions,
  })
  const selected = grid.selected((r) => r.id)

  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        title={scope === "worker" ? t("我的指令") : t("动态指令")}
        description={scope === "worker" ? t("自己保存的常用指令，可在被授权的 SSH 主机上批量执行") : t("常用的 Shell 指令，可在多台主机上批量执行")}
        actions={
          can("command-add") && (
            <Button
              onClick={() => {
                setEditingId(null)
                setFormOpen(true)
              }}
            >
              <PlusIcon aria-hidden="true" />
              {t("新建指令")}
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
        emptyMessage={name ? t("没有符合条件的指令") : t("还没有指令")}
        toolbar={
          <>
            <SearchInput
              value={keyword}
              onChange={(v) => {
                setKeyword(v)
                grid.resetPage()
              }}
              placeholder={t("搜索指令名称")}
            />
            {selected.length > 0 && can("command-del") && (
              <Button variant="outline" className="sm:ml-auto" onClick={() => setPendingDelete(selected)}>
                <Trash2Icon aria-hidden="true" />
                {t("删除所选（{count}）", { count: selected.length })}
              </Button>
            )}
          </>
        }
      />
      <CommandFormSheet scope={scope} open={formOpen} onOpenChange={setFormOpen} id={editingId} />
      {executing && <ExecuteDialog scope={scope} command={executing} onOpenChange={(o) => !o && setExecuting(null)} />}
      {owning && (
        <ChangeOwnerDialog
          resource="commands"
          item={owning}
          onOpenChange={(o) => !o && setOwning(null)}
          onChanged={() => void queryClient.invalidateQueries({ queryKey: ["commands"] })}
        />
      )}
      <ConfirmDialog
        open={pendingDelete !== null}
        onOpenChange={(o) => !o && setPendingDelete(null)}
        title={t("删除指令")}
        description={pendingDelete?.length === 1 ? t("确定删除「{name}」？", { name: pendingDelete[0].name }) : t("确定删除所选的 {count} 条指令？", { count: pendingDelete?.length ?? 0 })}
        confirmText={t("删除")}
        pending={remove.isPending}
        onConfirm={() => pendingDelete && remove.mutate(pendingDelete)}
      />
    </div>
  )
}
