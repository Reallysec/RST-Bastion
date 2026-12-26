// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { useEffect, useMemo, useState } from "react"
import { Controller, useForm } from "react-hook-form"
import { zodResolver } from "@hookform/resolvers/zod"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { type ColumnDef, useTable } from "@tanstack/react-table"
import { MoreHorizontalIcon, PencilIcon, PlusIcon, ServerIcon, Trash2Icon } from "lucide-react"
import { toast } from "sonner"
import { z } from "zod"

import { ConfirmDialog } from "@/components/confirm-dialog"
import { GridPanel } from "@/components/grid-panel"
import { MultiSelect } from "@/components/multi-select"
import { PageHeader } from "@/components/page-header"
import { SearchInput } from "@/components/search-input"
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
import { Sheet, SheetContent, SheetDescription, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet"
import { Skeleton } from "@/components/ui/skeleton"
import { Spinner } from "@/components/ui/spinner"
import { useAuth } from "@/features/auth/auth-context"
import { AuthorisedSheet, type AuthorisedSubject } from "@/features/authorised/authorised-sheet"
import { t } from "@/lib/i18n"
import { useDebouncedValue } from "@/lib/use-debounced-value"
import { useServerGrid } from "@/lib/use-server-grid"
import { userApi, userGroupApi, type UserGroupRow } from "./identity-api"

const schema = z.object({
  name: z.string().trim().min(1, t("请输入用户组名称")).max(200),
  members: z.array(z.string()),
})
type FormValues = z.infer<typeof schema>
const EMPTY: FormValues = { name: "", members: [] }

function UserGroupFormSheet({ open, onOpenChange, id }: { open: boolean; onOpenChange: (o: boolean) => void; id: string | null }) {
  const queryClient = useQueryClient()
  const editing = Boolean(id)
  const detail = useQuery({ queryKey: ["user-group", id], queryFn: () => userGroupApi.get(id as string), enabled: open && editing })
  const users = useQuery({ queryKey: ["users", "all"], queryFn: userApi.all, enabled: open })
  const { register, control, handleSubmit, reset, formState } = useForm<FormValues>({ resolver: zodResolver(schema), defaultValues: EMPTY })

  useEffect(() => {
    if (!open) return
    if (!editing) reset(EMPTY)
    else if (detail.data) reset({ name: detail.data.name, members: (detail.data.members ?? []).map((m) => m.id) })
  }, [open, editing, detail.data, reset])

  const save = useMutation({
    mutationFn: (v: FormValues) => (editing ? userGroupApi.update(id as string, v) : userGroupApi.create(v)),
    onSuccess: () => {
      toast.success(editing ? t("用户组已更新") : t("用户组已创建"))
      void queryClient.invalidateQueries({ queryKey: ["user-groups"] })
      void queryClient.invalidateQueries({ queryKey: ["user-group", id] })
      onOpenChange(false)
    },
    onError: (e) => toast.error(e instanceof Error ? e.message : t("保存失败")),
  })
  const loading = editing && detail.isLoading

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent className="w-full gap-0 sm:max-w-md">
        <SheetHeader>
          <SheetTitle>{editing ? t("编辑用户组") : t("新建用户组")}</SheetTitle>
          <SheetDescription>{t("授权给用户组的资产，组内所有成员都可以访问。")}</SheetDescription>
        </SheetHeader>
        {loading ? (
          <div className="flex flex-col gap-4 p-4">
            <Skeleton className="h-9 w-full" />
            <Skeleton className="h-9 w-full" />
          </div>
        ) : (
          <form id="user-group-form" className="min-h-0 flex-1 overflow-y-auto px-4 pb-4" onSubmit={handleSubmit((v) => save.mutate(v))}>
            <FieldGroup className="gap-4">
              <Field data-invalid={!!formState.errors.name}>
                <FieldLabel htmlFor="ug-name">{t("名称")}</FieldLabel>
                <Input id="ug-name" {...register("name")} aria-invalid={!!formState.errors.name} />
                <FieldError errors={[formState.errors.name]} />
              </Field>
              <Field>
                <FieldLabel htmlFor="ug-members">{t("成员")}</FieldLabel>
                <Controller
                  control={control}
                  name="members"
                  render={({ field }) => (
                    <MultiSelect
                      id="ug-members"
                      options={(users.data ?? []).map((u) => ({ value: u.id, label: u.nickname }))}
                      value={field.value}
                      onChange={field.onChange}
                      loading={users.isLoading}
                      placeholder={t("选择成员")}
                    />
                  )}
                />
              </Field>
            </FieldGroup>
          </form>
        )}
        <SheetFooter className="flex-row justify-end border-t">
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            {t("取消")}
          </Button>
          <Button type="submit" form="user-group-form" disabled={save.isPending || loading}>
            {save.isPending && <Spinner />}
            {t("保存")}
          </Button>
        </SheetFooter>
      </SheetContent>
    </Sheet>
  )
}

export function UserGroupsPage() {
  const queryClient = useQueryClient()
  const { can } = useAuth()
  const [keyword, setKeyword] = useState("")
  const name = useDebouncedValue(keyword, 300)
  const [formOpen, setFormOpen] = useState(false)
  const [editingId, setEditingId] = useState<string | null>(null)
  const [pendingDelete, setPendingDelete] = useState<UserGroupRow[] | null>(null)
  const [authorising, setAuthorising] = useState<AuthorisedSubject | null>(null)

  const grid = useServerGrid<UserGroupRow>({
    key: ["user-groups", name],
    fetch: (p, signal) => userGroupApi.paging({ ...p, name }, signal),
    sortFields: { name: "name", created: "created" },
  })

  const remove = useMutation({
    mutationFn: (rows: UserGroupRow[]) => userGroupApi.remove(rows.map((r) => r.id)),
    onSuccess: (_, rows) => {
      toast.success(t("已删除 {count} 个用户组", { count: rows.length }))
      grid.setRowSelection({})
      setPendingDelete(null)
      void queryClient.invalidateQueries({ queryKey: ["user-groups"] })
    },
    onError: (e) => toast.error(e instanceof Error ? e.message : t("删除失败")),
  })

  const columns = useMemo<ColumnDef<DataGridFeatures, UserGroupRow>[]>(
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
        size: 260,
      },
      {
        accessorKey: "assetCount",
        id: "assetCount",
        header: t("授权资产"),
        cell: ({ row }) => <span className="tabular-nums">{row.original.assetCount ?? 0}</span>,
        enableSorting: false,
        size: 100,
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
                {can("user-group-edit") && (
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
                {can("user-group-authorised-asset") && (
                  <DropdownMenuItem
                    onSelect={() => setAuthorising({ kind: "userGroup", id: row.original.id, name: row.original.name })}
                  >
                    <ServerIcon aria-hidden="true" />
                    {t("资产授权")}
                  </DropdownMenuItem>
                )}
                {can("user-group-del") && (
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
    getRowId: (r: UserGroupRow) => r.id,
    enableRowSelection: true,
    ...grid.tableOptions,
  })
  const selected = grid.selected((r) => r.id)

  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        title={t("用户组")}
        description={t("按团队批量授权资产")}
        actions={
          can("user-group-add") && (
            <Button
              onClick={() => {
                setEditingId(null)
                setFormOpen(true)
              }}
            >
              <PlusIcon aria-hidden="true" />
              {t("新建用户组")}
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
        emptyMessage={name ? t("没有符合条件的用户组") : t("还没有用户组")}
        toolbar={
          <>
            <SearchInput
              value={keyword}
              onChange={(v) => {
                setKeyword(v)
                grid.resetPage()
              }}
              placeholder={t("搜索用户组名称")}
            />
            {selected.length > 0 && can("user-group-del") && (
              <Button variant="outline" className="sm:ml-auto" onClick={() => setPendingDelete(selected)}>
                <Trash2Icon aria-hidden="true" />
                {t("删除所选（{count}）", { count: selected.length })}
              </Button>
            )}
          </>
        }
      />
      <UserGroupFormSheet open={formOpen} onOpenChange={setFormOpen} id={editingId} />
      <AuthorisedSheet subject={authorising} onOpenChange={(o) => !o && setAuthorising(null)} />
      <ConfirmDialog
        open={pendingDelete !== null}
        onOpenChange={(o) => !o && setPendingDelete(null)}
        title={t("删除用户组")}
        description={
          pendingDelete?.length === 1
            ? t("确定删除「{name}」？组内成员将失去通过该组获得的资产授权。", { name: pendingDelete[0].name })
            : t("确定删除所选的 {count} 个用户组？组内成员将失去通过该组获得的资产授权。", { count: pendingDelete?.length ?? 0 })
        }
        confirmText={t("删除")}
        pending={remove.isPending}
        onConfirm={() => pendingDelete && remove.mutate(pendingDelete)}
      />
    </div>
  )
}
