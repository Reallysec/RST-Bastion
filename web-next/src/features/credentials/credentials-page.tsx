// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { useEffect, useMemo, useState } from "react"
import { Controller, useForm, useWatch } from "react-hook-form"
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
import { Field, FieldError, FieldGroup, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group"
import { Sheet, SheetContent, SheetDescription, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet"
import { Skeleton } from "@/components/ui/skeleton"
import { Spinner } from "@/components/ui/spinner"
import { Textarea } from "@/components/ui/textarea"
import { api, type Page } from "@/lib/api"
import { t } from "@/lib/i18n"
import { useDebouncedValue } from "@/lib/use-debounced-value"
import { useServerGrid } from "@/lib/use-server-grid"

type CredentialType = "custom" | "private-key"
type CredentialRow = {
  id: string
  name: string
  type: CredentialType
  username: string
  created: string
  ownerName: string
}
type CredentialDetail = CredentialRow & {
  passwordSet?: boolean
  privateKeySet?: boolean
  passphraseSet?: boolean
}

const TYPE_LABEL: Record<CredentialType, string> = { custom: t("密码"), "private-key": t("密钥") }

const credentialApi = {
  paging: (q: Record<string, string | number | undefined>, signal?: AbortSignal) =>
    api.get<Page<CredentialRow>>("/credentials/paging", q, signal),
  get: (id: string) => api.get<CredentialDetail>(`/credentials/${id}`),
  create: (v: unknown) => api.post<unknown>("/credentials", v),
  update: (id: string, v: unknown) => api.put<null>(`/credentials/${id}`, v),
  remove: (ids: string[]) => api.del<null>(`/credentials/${ids.map(encodeURIComponent).join(",")}`),
}

const schema = z.object({
  name: z.string().trim().min(1, t("请输入凭证名称")).max(200),
  type: z.enum(["custom", "private-key"]),
  username: z.string().max(200).optional(),
  password: z.string().max(500).optional(),
  privateKey: z.string().optional(),
  passphrase: z.string().max(500).optional(),
})
type FormValues = z.infer<typeof schema>
const EMPTY: FormValues = { name: "", type: "custom", username: "", password: "", privateKey: "", passphrase: "" }

function CredentialFormSheet({
  open,
  onOpenChange,
  id,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  id: string | null
}) {
  const queryClient = useQueryClient()
  const editing = Boolean(id)
  const detail = useQuery({
    queryKey: ["credential", id],
    queryFn: () => credentialApi.get(id as string),
    enabled: open && editing,
  })
  const { register, control, handleSubmit, reset, formState } = useForm<FormValues>({
    resolver: zodResolver(schema),
    defaultValues: EMPTY,
  })
  const type = useWatch({ control, name: "type" })

  useEffect(() => {
    if (!open) return
    if (!editing) reset(EMPTY)
    else if (detail.data)
      reset({
        ...EMPTY,
        name: detail.data.name,
        type: detail.data.type,
        username: detail.data.username === "-" ? "" : detail.data.username,
      })
  }, [open, editing, detail.data, reset])

  const save = useMutation({
    mutationFn: (v: FormValues) => (editing ? credentialApi.update(id as string, v) : credentialApi.create(v)),
    onSuccess: () => {
      toast.success(editing ? t("凭证已更新") : t("凭证已创建"))
      void queryClient.invalidateQueries({ queryKey: ["credentials"] })
      void queryClient.invalidateQueries({ queryKey: ["credential", id] })
      onOpenChange(false)
    },
    onError: (e) => toast.error(e instanceof Error ? e.message : t("保存失败")),
  })

  const hint = (set?: boolean) => (editing && set ? t("已设置，留空表示不修改") : undefined)
  const loading = editing && detail.isLoading

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent className="w-full gap-0 sm:max-w-md">
        <SheetHeader>
          <SheetTitle>{editing ? t("编辑凭证") : t("新建凭证")}</SheetTitle>
          <SheetDescription>{t("多个资产共用同一套账号时使用，修改后对所有引用的资产生效。")}</SheetDescription>
        </SheetHeader>
        {loading ? (
          <div className="flex flex-col gap-4 p-4">
            {Array.from({ length: 4 }, (_, i) => (
              <Skeleton key={i} className="h-9 w-full" />
            ))}
          </div>
        ) : (
          <form
            id="credential-form"
            className="min-h-0 flex-1 overflow-y-auto px-4 pb-4"
            onSubmit={handleSubmit((v) => save.mutate(v))}
          >
            <FieldGroup className="gap-4">
              <Field data-invalid={!!formState.errors.name}>
                <FieldLabel htmlFor="cred-name">{t("名称")}</FieldLabel>
                <Input id="cred-name" {...register("name")} aria-invalid={!!formState.errors.name} />
                <FieldError errors={[formState.errors.name]} />
              </Field>
              <Field>
                <FieldLabel>{t("类型")}</FieldLabel>
                <Controller
                  control={control}
                  name="type"
                  render={({ field }) => (
                    <RadioGroup value={field.value} onValueChange={field.onChange} className="flex gap-4">
                      {(Object.keys(TYPE_LABEL) as CredentialType[]).map((t) => (
                        <Field key={t} orientation="horizontal" className="w-auto gap-2">
                          <RadioGroupItem value={t} id={`cred-type-${t}`} />
                          <FieldLabel htmlFor={`cred-type-${t}`} className="font-normal">
                            {TYPE_LABEL[t]}
                          </FieldLabel>
                        </Field>
                      ))}
                    </RadioGroup>
                  )}
                />
              </Field>
              <Field>
                <FieldLabel htmlFor="cred-username">{t("用户名")}</FieldLabel>
                <Input id="cred-username" autoComplete="off" {...register("username")} />
              </Field>
              {type === "custom" ? (
                <Field>
                  <FieldLabel htmlFor="cred-password">{t("密码")}</FieldLabel>
                  <Input
                    id="cred-password"
                    type="password"
                    autoComplete="new-password"
                    placeholder={hint(detail.data?.passwordSet)}
                    {...register("password")}
                  />
                </Field>
              ) : (
                <>
                  <Field>
                    <FieldLabel htmlFor="cred-key">{t("私钥")}</FieldLabel>
                    <Textarea
                      id="cred-key"
                      rows={6}
                      className="font-mono text-xs"
                      placeholder={hint(detail.data?.privateKeySet) ?? "-----BEGIN OPENSSH PRIVATE KEY-----"}
                      {...register("privateKey")}
                    />
                  </Field>
                  <Field>
                    <FieldLabel htmlFor="cred-passphrase">{t("私钥口令")}</FieldLabel>
                    <Input
                      id="cred-passphrase"
                      type="password"
                      autoComplete="new-password"
                      placeholder={hint(detail.data?.passphraseSet)}
                      {...register("passphrase")}
                    />
                  </Field>
                </>
              )}
            </FieldGroup>
          </form>
        )}
        <SheetFooter className="flex-row justify-end border-t">
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            {t("取消")}
          </Button>
          <Button type="submit" form="credential-form" disabled={save.isPending || loading}>
            {save.isPending && <Spinner />}
            {t("保存")}
          </Button>
        </SheetFooter>
      </SheetContent>
    </Sheet>
  )
}

export function CredentialsPage() {
  const queryClient = useQueryClient()
  const [keyword, setKeyword] = useState("")
  const name = useDebouncedValue(keyword, 300)
  const [formOpen, setFormOpen] = useState(false)
  const [editingId, setEditingId] = useState<string | null>(null)
  const [pendingDelete, setPendingDelete] = useState<CredentialRow[] | null>(null)

  const grid = useServerGrid<CredentialRow>({
    key: ["credentials", name],
    fetch: (p, signal) => credentialApi.paging({ ...p, name }, signal),
    sortFields: { name: "name", created: "created" },
  })

  const remove = useMutation({
    mutationFn: (rows: CredentialRow[]) => credentialApi.remove(rows.map((r) => r.id)),
    onSuccess: (_, rows) => {
      toast.success(t("已删除 {count} 个凭证", { count: rows.length }))
      grid.setRowSelection({})
      setPendingDelete(null)
      void queryClient.invalidateQueries({ queryKey: ["credentials"] })
    },
    onError: (e) => toast.error(e instanceof Error ? e.message : t("删除失败")),
  })

  const columns = useMemo<ColumnDef<DataGridFeatures, CredentialRow>[]>(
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
        size: 220,
      },
      {
        accessorKey: "type",
        id: "type",
        header: t("类型"),
        cell: ({ row }) => (
          <Badge variant={row.original.type === "custom" ? "info-light" : "primary-light"} size="sm">
            {TYPE_LABEL[row.original.type] ?? row.original.type}
          </Badge>
        ),
        enableSorting: false,
        size: 90,
      },
      {
        accessorKey: "username",
        id: "username",
        header: t("用户名"),
        cell: ({ row }) => <span className="font-mono text-xs">{row.original.username === "-" ? "—" : row.original.username}</span>,
        enableSorting: false,
        size: 160,
      },
      {
        accessorKey: "ownerName",
        id: "ownerName",
        header: t("所有者"),
        enableSorting: false,
        size: 120,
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
                <DropdownMenuItem
                  onSelect={() => {
                    setEditingId(row.original.id)
                    setFormOpen(true)
                  }}
                >
                  <PencilIcon aria-hidden="true" />
                  {t("编辑")}
                </DropdownMenuItem>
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
        size: 60,
      },
    ],
    []
  )

  const table = useTable({
    features: dataGridFeatures,
    columns,
    data: grid.rows,
    getRowId: (r: CredentialRow) => r.id,
    enableRowSelection: true,
    ...grid.tableOptions,
  })
  const selected = grid.selected((r) => r.id)

  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        title={t("授权凭证")}
        description={t("可被多个资产复用的账号密码或密钥")}
        actions={
          <Button
            onClick={() => {
              setEditingId(null)
              setFormOpen(true)
            }}
          >
            <PlusIcon aria-hidden="true" />
            {t("新建凭证")}
          </Button>
        }
      />
      <GridPanel
        table={table}
        total={grid.total}
        isLoading={grid.isLoading}
        error={grid.query.error}
        onRetry={() => void grid.query.refetch()}
        emptyMessage={name ? t("没有符合条件的凭证") : t("还没有凭证")}
        toolbar={
          <>
            <SearchInput
              value={keyword}
              onChange={(v) => {
                setKeyword(v)
                grid.resetPage()
              }}
              placeholder={t("搜索凭证名称")}
            />
            {selected.length > 0 && (
              <Button variant="outline" className="sm:ml-auto" onClick={() => setPendingDelete(selected)}>
                <Trash2Icon aria-hidden="true" />
                {t("删除所选（{count}）", { count: selected.length })}
              </Button>
            )}
          </>
        }
      />
      <CredentialFormSheet open={formOpen} onOpenChange={setFormOpen} id={editingId} />
      <ConfirmDialog
        open={pendingDelete !== null}
        onOpenChange={(o) => !o && setPendingDelete(null)}
        title={t("删除凭证")}
        description={
          pendingDelete?.length === 1
            ? t("确定删除「{name}」？引用它的资产将无法登录。", { name: pendingDelete[0].name })
            : t("确定删除所选的 {count} 个凭证？引用它的资产将无法登录。", { count: pendingDelete?.length ?? 0 })
        }
        confirmText={t("删除")}
        pending={remove.isPending}
        onConfirm={() => pendingDelete && remove.mutate(pendingDelete)}
      />
    </div>
  )
}
