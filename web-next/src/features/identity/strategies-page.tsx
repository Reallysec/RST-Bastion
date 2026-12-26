// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { useEffect, useMemo, useState } from "react"
import { Controller, useForm } from "react-hook-form"
import { zodResolver } from "@hookform/resolvers/zod"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { type ColumnDef, useTable } from "@tanstack/react-table"
import { MoreHorizontalIcon, PencilIcon, PlusIcon, Trash2Icon } from "lucide-react"
import { toast } from "sonner"
import { z } from "zod"

import { ConfirmDialog } from "@/components/confirm-dialog"
import { GridPanel } from "@/components/grid-panel"
import { PageHeader } from "@/components/page-header"
import { SearchInput } from "@/components/search-input"
import { Badge } from "@/components/reui/badge"
import { dataGridFeatures, type DataGridFeatures } from "@/components/reui/data-grid/data-grid"
import { DataGridColumnHeader } from "@/components/reui/data-grid/data-grid-column-header"
import { DataGridTableRowSelect, DataGridTableRowSelectAll } from "@/components/reui/data-grid/data-grid-table"
import { Button } from "@/components/ui/button"
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import { Field, FieldDescription, FieldError, FieldGroup, FieldLabel, FieldLegend, FieldSet } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { Sheet, SheetContent, SheetDescription, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet"
import { Skeleton } from "@/components/ui/skeleton"
import { Spinner } from "@/components/ui/spinner"
import { Switch } from "@/components/ui/switch"
import { useAuth } from "@/features/auth/auth-context"
import { t } from "@/lib/i18n"
import { useDebouncedValue } from "@/lib/use-debounced-value"
import { useServerGrid } from "@/lib/use-server-grid"
import { STRATEGY_FLAGS, strategyApi, type Strategy, type StrategyFlag } from "./identity-api"

const schema = z.object({
  name: z.string().trim().min(1, t("请输入策略名称")).max(200),
  upload: z.boolean(),
  download: z.boolean(),
  edit: z.boolean(),
  delete: z.boolean(),
  rename: z.boolean(),
  createDir: z.boolean(),
  copy: z.boolean(),
  paste: z.boolean(),
})
type FormValues = z.infer<typeof schema>
const EMPTY: FormValues = {
  name: "",
  upload: false,
  download: false,
  edit: false,
  delete: false,
  rename: false,
  createDir: false,
  copy: false,
  paste: false,
}

const FILE_FLAGS = STRATEGY_FLAGS.filter((f) => f.key !== "copy" && f.key !== "paste")
const CLIPBOARD_FLAGS = STRATEGY_FLAGS.filter((f) => f.key === "copy" || f.key === "paste")

function StrategyFormSheet({ open, onOpenChange, id }: { open: boolean; onOpenChange: (o: boolean) => void; id: string | null }) {
  const queryClient = useQueryClient()
  const editing = Boolean(id)
  const detail = useQuery({ queryKey: ["strategy", id], queryFn: () => strategyApi.get(id as string), enabled: open && editing })
  const { register, control, handleSubmit, reset, formState } = useForm<FormValues>({ resolver: zodResolver(schema), defaultValues: EMPTY })

  useEffect(() => {
    if (!open) return
    if (!editing) reset(EMPTY)
    else if (detail.data) {
      const d = detail.data
      reset({ name: d.name, ...Object.fromEntries(STRATEGY_FLAGS.map((f) => [f.key, !!d[f.key]])) } as FormValues)
    }
  }, [open, editing, detail.data, reset])

  const save = useMutation({
    mutationFn: (v: FormValues) => (editing ? strategyApi.update(id as string, v) : strategyApi.create(v)),
    onSuccess: () => {
      toast.success(editing ? t("策略已更新") : t("策略已创建"))
      void queryClient.invalidateQueries({ queryKey: ["strategies"] })
      void queryClient.invalidateQueries({ queryKey: ["strategy", id] })
      onOpenChange(false)
    },
    onError: (e) => toast.error(e instanceof Error ? e.message : t("保存失败")),
  })
  const loading = editing && detail.isLoading

  const flagGroup = (legend: string, flags: readonly { key: StrategyFlag; label: string }[], hint?: string) => (
    <FieldSet>
      <FieldLegend variant="label">{legend}</FieldLegend>
      <div className="grid grid-cols-2 gap-3">
        {flags.map((f) => (
          <Controller
            key={f.key}
            control={control}
            name={f.key}
            render={({ field }) => (
              <Field orientation="horizontal" className="gap-2">
                <Switch id={`strategy-${f.key}`} checked={field.value} onCheckedChange={field.onChange} />
                <FieldLabel htmlFor={`strategy-${f.key}`} className="font-normal">
                  {f.label}
                </FieldLabel>
              </Field>
            )}
          />
        ))}
      </div>
      {hint && <FieldDescription>{hint}</FieldDescription>}
    </FieldSet>
  )

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent className="w-full gap-0 sm:max-w-md">
        <SheetHeader>
          <SheetTitle>{editing ? t("编辑授权策略") : t("新建授权策略")}</SheetTitle>
          <SheetDescription>{t("在资产授权时选用，限制会话中的文件传输与剪贴板。未选择策略的授权不做限制。")}</SheetDescription>
        </SheetHeader>
        {loading ? (
          <div className="flex flex-col gap-4 p-4">
            {Array.from({ length: 4 }, (_, i) => (
              <Skeleton key={i} className="h-9 w-full" />
            ))}
          </div>
        ) : (
          <form id="strategy-form" className="min-h-0 flex-1 overflow-y-auto px-4 pb-4" onSubmit={handleSubmit((v) => save.mutate(v))}>
            <FieldGroup className="gap-6">
              <Field data-invalid={!!formState.errors.name}>
                <FieldLabel htmlFor="strategy-name">{t("名称")}</FieldLabel>
                <Input id="strategy-name" {...register("name")} aria-invalid={!!formState.errors.name} />
                <FieldError errors={[formState.errors.name]} />
              </Field>
              {/* guacd 的映射盘没有逐项操作的开关：远程桌面里用资源管理器操作映射盘不受这些限制 */}
              {flagGroup(t("文件"), FILE_FLAGS, t("只作用于网页文件管理；远程桌面内直接操作映射盘不受限制。"))}
              {flagGroup(t("剪贴板（图形会话）"), CLIPBOARD_FLAGS)}
            </FieldGroup>
          </form>
        )}
        <SheetFooter className="flex-row justify-end border-t">
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            {t("取消")}
          </Button>
          <Button type="submit" form="strategy-form" disabled={save.isPending || loading}>
            {save.isPending && <Spinner />}
            {t("保存")}
          </Button>
        </SheetFooter>
      </SheetContent>
    </Sheet>
  )
}

export function StrategiesPage() {
  const queryClient = useQueryClient()
  const { can } = useAuth()
  const [keyword, setKeyword] = useState("")
  const name = useDebouncedValue(keyword, 300)
  const [formOpen, setFormOpen] = useState(false)
  const [editingId, setEditingId] = useState<string | null>(null)
  const [pendingDelete, setPendingDelete] = useState<Strategy[] | null>(null)

  const grid = useServerGrid<Strategy>({
    key: ["strategies", name],
    fetch: (p, signal) => strategyApi.paging({ ...p, name }, signal),
    sortFields: { name: "name", created: "created" },
  })

  const remove = useMutation({
    mutationFn: (rows: Strategy[]) => strategyApi.remove(rows.map((r) => r.id)),
    onSuccess: (_, rows) => {
      toast.success(t("已删除 {count} 个策略", { count: rows.length }))
      grid.setRowSelection({})
      setPendingDelete(null)
      void queryClient.invalidateQueries({ queryKey: ["strategies"] })
    },
    onError: (e) => toast.error(e instanceof Error ? e.message : t("删除失败")),
  })

  const columns = useMemo<ColumnDef<DataGridFeatures, Strategy>[]>(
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
        size: 180,
      },
      {
        id: "flags",
        header: t("允许的操作"),
        cell: ({ row }) => {
          const on = STRATEGY_FLAGS.filter((f) => row.original[f.key])
          return on.length === 0 ? (
            <span className="text-muted-foreground text-xs">{t("全部禁止")}</span>
          ) : (
            <div className="flex flex-wrap gap-1">
              {on.map((f) => (
                <Badge key={f.key} variant="success-light" size="sm">
                  {f.label}
                </Badge>
              ))}
            </div>
          )
        },
        enableSorting: false,
        size: 360,
      },
      {
        accessorKey: "created",
        id: "created",
        header: ({ column }) => <DataGridColumnHeader column={column} title={t("创建时间")} />,
        cell: ({ row }) => <span className="text-muted-foreground text-xs tabular-nums">{row.original.created}</span>,
        size: 170,
      },
      {
        id: "actions",
        header: () => <span className="sr-only">{t("操作")}</span>,
        cell: ({ row }) => (
          <div className="flex justify-end">
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button size="icon-sm" variant="ghost" aria-label={t("{name} 的更多操作", { name: row.original.name })}>
                  <MoreHorizontalIcon aria-hidden="true" />
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end">
                {can("strategy-edit") && (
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
                {can("strategy-del") && (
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
        size: 60,
      },
    ],
    [can]
  )

  const table = useTable({
    features: dataGridFeatures,
    columns,
    data: grid.rows,
    getRowId: (r: Strategy) => r.id,
    enableRowSelection: true,
    ...grid.tableOptions,
  })
  const selected = grid.selected((r) => r.id)

  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        title={t("授权策略")}
        description={t("资产授权时使用的文件传输与剪贴板权限模板")}
        actions={
          can("strategy-add") && (
            <Button
              onClick={() => {
                setEditingId(null)
                setFormOpen(true)
              }}
            >
              <PlusIcon aria-hidden="true" />
              {t("新建策略")}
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
        emptyMessage={name ? t("没有符合条件的策略") : t("还没有授权策略")}
        toolbar={
          <>
            <SearchInput
              value={keyword}
              onChange={(v) => {
                setKeyword(v)
                grid.resetPage()
              }}
              placeholder={t("搜索策略名称")}
            />
            {selected.length > 0 && can("strategy-del") && (
              <Button variant="outline" className="sm:ml-auto" onClick={() => setPendingDelete(selected)}>
                <Trash2Icon aria-hidden="true" />
                {t("删除所选（{count}）", { count: selected.length })}
              </Button>
            )}
          </>
        }
      />
      <StrategyFormSheet open={formOpen} onOpenChange={setFormOpen} id={editingId} />
      <ConfirmDialog
        open={pendingDelete !== null}
        onOpenChange={(o) => !o && setPendingDelete(null)}
        title={t("删除授权策略")}
        description={
          pendingDelete?.length === 1
            ? t("确定删除「{name}」？引用它的授权将禁止全部文件与剪贴板操作。", { name: pendingDelete[0].name })
            : t("确定删除所选的 {count} 个策略？引用它的授权将禁止全部文件与剪贴板操作。", { count: pendingDelete?.length ?? 0 })
        }
        confirmText={t("删除")}
        pending={remove.isPending}
        onConfirm={() => pendingDelete && remove.mutate(pendingDelete)}
      />
    </div>
  )
}
