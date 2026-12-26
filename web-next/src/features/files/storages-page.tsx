// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { useEffect, useMemo, useState } from "react"
import { Controller, useForm } from "react-hook-form"
import { zodResolver } from "@hookform/resolvers/zod"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { type ColumnDef, useTable } from "@tanstack/react-table"
import { FolderOpenIcon, MoreHorizontalIcon, PencilIcon, PlusIcon, Trash2Icon } from "lucide-react"
import { toast } from "sonner"
import { z } from "zod"

import { ConfirmDialog } from "@/components/confirm-dialog"
import { GridPanel } from "@/components/grid-panel"
import { PageHeader } from "@/components/page-header"
import { SearchInput } from "@/components/search-input"
import { Badge } from "@/components/reui/badge"
import { dataGridFeatures, type DataGridFeatures } from "@/components/reui/data-grid/data-grid"
import { DataGridColumnHeader } from "@/components/reui/data-grid/data-grid-column-header"
import { Button } from "@/components/ui/button"
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import { Field, FieldDescription, FieldError, FieldGroup, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { InputGroup, InputGroupAddon, InputGroupInput, InputGroupText } from "@/components/ui/input-group"
import { Sheet, SheetContent, SheetDescription, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet"
import { Skeleton } from "@/components/ui/skeleton"
import { Spinner } from "@/components/ui/spinner"
import { Switch } from "@/components/ui/switch"
import { useAuth } from "@/features/auth/auth-context"
import { api, type Page } from "@/lib/api"
import { useDebouncedValue } from "@/lib/use-debounced-value"
import { useServerGrid } from "@/lib/use-server-grid"
import { FileBrowser, formatSize } from "./file-browser"
import { t, translateMessage } from "@/lib/i18n"

type StorageRow = {
  id: string
  name: string
  isShare: boolean
  limitSize: number
  usedSize: number
  isDefault: boolean
  owner: string
  ownerName: string
  created: string
}

const MB = 1024 * 1024

const storageApi = {
  paging: (q: Record<string, string | number | undefined>, signal?: AbortSignal) =>
    api.get<Page<StorageRow>>("/storages/paging", q, signal),
  get: (id: string) => api.get<StorageRow>(`/storages/${id}`),
  create: (v: unknown) => api.post<string>("/storages", v),
  update: (id: string, v: unknown) => api.put<string>(`/storages/${id}`, v),
  remove: (id: string) => api.del<null>(`/storages/${encodeURIComponent(id)}`),
}

const schema = z.object({
  name: z.string().trim().min(1, t("请输入名称")).max(200),
  isShare: z.boolean(),
  /** MB，留空表示不限制 */
  limitMb: z.union([z.literal(""), z.coerce.number<string>().int(t("请输入整数")).positive(t("请输入正数"))]),
})
type FormInput = z.input<typeof schema>
type FormValues = z.output<typeof schema>
const EMPTY: FormInput = { name: "", isShare: false, limitMb: "" }

function StorageFormSheet({ open, onOpenChange, id }: { open: boolean; onOpenChange: (o: boolean) => void; id: string | null }) {
  const queryClient = useQueryClient()
  const editing = Boolean(id)
  const detail = useQuery({ queryKey: ["storage", id], queryFn: () => storageApi.get(id as string), enabled: open && editing })
  const { register, control, handleSubmit, reset, formState } = useForm<FormInput, unknown, FormValues>({
    resolver: zodResolver(schema),
    defaultValues: EMPTY,
  })

  useEffect(() => {
    if (!open) return
    if (!editing) reset(EMPTY)
    else if (detail.data)
      reset({
        name: detail.data.name,
        isShare: detail.data.isShare,
        limitMb: detail.data.limitSize > 0 ? String(Math.ceil(detail.data.limitSize / MB)) : "",
      })
  }, [open, editing, detail.data, reset])

  const save = useMutation({
    mutationFn: (v: FormValues) => {
      const body = { name: v.name, isShare: v.isShare, limitSize: v.limitMb === "" ? -1 : v.limitMb * MB }
      return editing ? storageApi.update(id as string, body) : storageApi.create(body)
    },
    onSuccess: () => {
      toast.success(editing ? t("空间已更新") : t("空间已创建"))
      void queryClient.invalidateQueries({ queryKey: ["storages"] })
      void queryClient.invalidateQueries({ queryKey: ["storage", id] })
      onOpenChange(false)
    },
    onError: (e) => toast.error(e instanceof Error ? e.message : t("保存失败")),
  })
  const loading = editing && detail.isLoading

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent className="w-full gap-0 sm:max-w-md">
        <SheetHeader>
          <SheetTitle>{editing ? t("编辑磁盘空间") : t("新建磁盘空间")}</SheetTitle>
          <SheetDescription>{t("磁盘空间可作为 RDP 会话的映射盘，用于在本地与远程桌面之间传输文件。")}</SheetDescription>
        </SheetHeader>
        {loading ? (
          <div className="flex flex-col gap-4 p-4">
            <Skeleton className="h-9 w-full" />
            <Skeleton className="h-9 w-full" />
          </div>
        ) : (
          <form id="storage-form" className="min-h-0 flex-1 overflow-y-auto px-4 pb-4" onSubmit={handleSubmit((v) => save.mutate(v))}>
            <FieldGroup className="gap-4">
              <Field data-invalid={!!formState.errors.name}>
                <FieldLabel htmlFor="storage-name">{t("名称")}</FieldLabel>
                <Input id="storage-name" {...register("name")} aria-invalid={!!formState.errors.name} />
                <FieldError errors={[formState.errors.name]} />
              </Field>
              <Field data-invalid={!!formState.errors.limitMb}>
                <FieldLabel htmlFor="storage-limit">{t("大小限制")}</FieldLabel>
                <InputGroup>
                  <InputGroupInput
                    id="storage-limit"
                    inputMode="numeric"
                    placeholder={t("不限制")}
                    {...register("limitMb")}
                    aria-invalid={!!formState.errors.limitMb}
                  />
                  <InputGroupAddon align="inline-end">
                    <InputGroupText>MB</InputGroupText>
                  </InputGroupAddon>
                </InputGroup>
                <FieldDescription>{t("留空表示不限制；不能小于已使用的大小。")}</FieldDescription>
                <FieldError errors={[formState.errors.limitMb]} />
              </Field>
              <Controller
                control={control}
                name="isShare"
                render={({ field }) => (
                  <Field orientation="horizontal">
                    <Switch id="storage-share" checked={field.value} onCheckedChange={field.onChange} />
                    <FieldLabel htmlFor="storage-share" className="font-normal">
                      {t("共享（可被所有用户的 RDP 会话映射）")}
                    </FieldLabel>
                  </Field>
                )}
              />
            </FieldGroup>
          </form>
        )}
        <SheetFooter className="flex-row justify-end border-t">
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            {t("取消")}
          </Button>
          <Button type="submit" form="storage-form" disabled={save.isPending || loading}>
            {save.isPending && <Spinner />}
            {t("保存")}
          </Button>
        </SheetFooter>
      </SheetContent>
    </Sheet>
  )
}

function UsageCell({ used, limit }: { used: number; limit: number }) {
  if (limit <= 0) return <span className="text-xs tabular-nums">{t("{size} / 不限", { size: formatSize(used) })}</span>
  const pct = Math.min(100, Math.round((Math.max(used, 0) / limit) * 100))
  return (
    <div className="flex items-center gap-2">
      <div className="bg-muted h-1.5 w-20 overflow-hidden rounded-full" role="progressbar" aria-valuenow={pct} aria-label={t("已用空间")}>
        <div className={pct >= 90 ? "bg-destructive h-full" : "bg-primary h-full"} style={{ width: `${pct}%` }} />
      </div>
      <span className="text-muted-foreground text-xs tabular-nums">
        {formatSize(used)} / {formatSize(limit)}
      </span>
    </div>
  )
}

export function StoragesPage() {
  const queryClient = useQueryClient()
  const { can } = useAuth()
  const [keyword, setKeyword] = useState("")
  const name = useDebouncedValue(keyword, 300)
  const [formOpen, setFormOpen] = useState(false)
  const [editingId, setEditingId] = useState<string | null>(null)
  const [browsing, setBrowsing] = useState<StorageRow | null>(null)
  const [pendingDelete, setPendingDelete] = useState<StorageRow | null>(null)

  const grid = useServerGrid<StorageRow>({
    key: ["storages", name],
    fetch: (p, signal) => storageApi.paging({ ...p, name }, signal),
    sortFields: { name: "name", created: "created" },
  })

  const remove = useMutation({
    mutationFn: (r: StorageRow) => storageApi.remove(r.id),
    onSuccess: () => {
      toast.success(t("空间已删除"))
      setPendingDelete(null)
      void queryClient.invalidateQueries({ queryKey: ["storages"] })
    },
    onError: (e) => toast.error(e instanceof Error ? e.message : t("删除失败")),
  })

  const browsePerms = useMemo(
    () => ({
      upload: can("storage-browse-upload"),
      download: can("storage-browse-download"),
      delete: can("storage-browse-rm"),
      rename: can("storage-browse-rename"),
      edit: can("storage-browse-edit"),
      mkdir: can("storage-browse-mkdir"),
    }),
    [can]
  )

  const columns = useMemo<ColumnDef<DataGridFeatures, StorageRow>[]>(
    () => [
      {
        accessorKey: "name",
        id: "name",
        header: ({ column }) => <DataGridColumnHeader column={column} title={t("名称")} />,
        cell: ({ row }) => (
          <div className="flex items-center gap-2">
            <span className="font-medium">{translateMessage(row.original.name)}</span>
            {row.original.isDefault && (
              <Badge variant="secondary" size="sm">
                {t("默认")}
              </Badge>
            )}
            {row.original.isShare && (
              <Badge variant="info-light" size="sm">
                {t("共享")}
              </Badge>
            )}
          </div>
        ),
        size: 240,
      },
      {
        id: "usage",
        header: t("使用情况"),
        cell: ({ row }) => <UsageCell used={row.original.usedSize} limit={row.original.limitSize} />,
        enableSorting: false,
        size: 220,
      },
      { accessorKey: "ownerName", id: "ownerName", header: t("所有者"), enableSorting: false, size: 120 },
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
        cell: ({ row }) => {
          const r = row.original
          return (
            <div className="flex justify-end gap-1">
              {can("storage-browse") && (
                <Button size="sm" variant="ghost" onClick={() => setBrowsing(r)}>
                  <FolderOpenIcon aria-hidden="true" />
                  {t("浏览")}
                </Button>
              )}
              <DropdownMenu>
                <DropdownMenuTrigger asChild>
                  <Button size="icon-sm" variant="ghost" aria-label={t("{name} 的更多操作", { name: r.name })}>
                    <MoreHorizontalIcon aria-hidden="true" />
                  </Button>
                </DropdownMenuTrigger>
                <DropdownMenuContent align="end">
                  {can("storage-edit") && (
                    <DropdownMenuItem
                      onSelect={() => {
                        setEditingId(r.id)
                        setFormOpen(true)
                      }}
                    >
                      <PencilIcon aria-hidden="true" />
                      {t("编辑")}
                    </DropdownMenuItem>
                  )}
                  {can("storage-del") && !r.isDefault && (
                    <>
                      <DropdownMenuSeparator />
                      <DropdownMenuItem variant="destructive" onSelect={() => setPendingDelete(r)}>
                        <Trash2Icon aria-hidden="true" />
                        {t("删除")}
                      </DropdownMenuItem>
                    </>
                  )}
                </DropdownMenuContent>
              </DropdownMenu>
            </div>
          )
        },
        enableSorting: false,
        size: 120,
      },
    ],
    [can]
  )

  const table = useTable({
    features: dataGridFeatures,
    columns,
    data: grid.rows,
    getRowId: (r: StorageRow) => r.id,
    ...grid.tableOptions,
  })

  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        title={t("磁盘空间")}
        description={t("用户的文件空间与共享空间，可在线浏览和管理文件")}
        actions={
          can("storage-add") && (
            <Button
              onClick={() => {
                setEditingId(null)
                setFormOpen(true)
              }}
            >
              <PlusIcon aria-hidden="true" />
              {t("新建空间")}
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
        emptyMessage={name ? t("没有符合条件的空间") : t("还没有磁盘空间")}
        toolbar={
          <SearchInput
            value={keyword}
            onChange={(v) => {
              setKeyword(v)
              grid.resetPage()
            }}
            placeholder={t("搜索空间名称")}
          />
        }
      />
      <StorageFormSheet open={formOpen} onOpenChange={setFormOpen} id={editingId} />
      <Sheet
        open={browsing !== null}
        onOpenChange={(o) => {
          if (!o) {
            setBrowsing(null)
            // 浏览期间可能上传/删除了文件，刷新使用量
            void queryClient.invalidateQueries({ queryKey: ["storages"] })
          }
        }}
      >
        <SheetContent className="w-full gap-0 sm:max-w-4xl">
          <SheetHeader>
            <SheetTitle>{translateMessage(browsing?.name ?? "")}</SheetTitle>
            <SheetDescription asChild>
              <div>{browsing ? <UsageCell used={browsing.usedSize} limit={browsing.limitSize} /> : null}</div>
            </SheetDescription>
          </SheetHeader>
          <div className="flex min-h-0 flex-1 flex-col px-4 pb-4">
            {browsing && <FileBrowser key={browsing.id} base={`/storages/${browsing.id}`} permissions={browsePerms} />}
          </div>
        </SheetContent>
      </Sheet>
      <ConfirmDialog
        open={pendingDelete !== null}
        onOpenChange={(o) => !o && setPendingDelete(null)}
        title={t("删除磁盘空间")}
        description={t("确定删除「{name}」？空间内的所有文件将被永久删除，不可恢复。", { name: pendingDelete?.name ?? "" })}
        confirmText={t("删除")}
        pending={remove.isPending}
        onConfirm={() => pendingDelete && remove.mutate(pendingDelete)}
      />
    </div>
  )
}
