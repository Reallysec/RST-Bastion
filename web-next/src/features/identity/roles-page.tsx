// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { useEffect, useMemo, useState } from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { type ColumnDef, useTable } from "@tanstack/react-table"
import { EyeIcon, MoreHorizontalIcon, PencilIcon, PlusIcon, Trash2Icon } from "lucide-react"
import { toast } from "sonner"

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
import { Field, FieldDescription, FieldError, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { Sheet, SheetContent, SheetDescription, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet"
import { Skeleton } from "@/components/ui/skeleton"
import { Spinner } from "@/components/ui/spinner"
import { useAuth } from "@/features/auth/auth-context"
import { useMyOrgs } from "@/features/orgs/org-api"
import { t } from "@/lib/i18n"
import { useDebouncedValue } from "@/lib/use-debounced-value"
import { useServerGrid } from "@/lib/use-server-grid"
import { roleApi, type RoleRow } from "./identity-api"
import { leavesFromRefs, MenuTree, refsFromLeaves } from "./menu-tree"

function RoleFormSheet({
  open,
  onOpenChange,
  role,
}: {
  open: boolean
  onOpenChange: (o: boolean) => void
  /** null 为新建 */
  role: RoleRow | null
}) {
  const queryClient = useQueryClient()
  const editing = role !== null
  const readOnly = editing && !role.modifiable
  const tree = useQuery({ queryKey: ["menus"], queryFn: roleApi.menus, enabled: open, staleTime: Infinity })
  const detail = useQuery({ queryKey: ["role", role?.id], queryFn: () => roleApi.get(role!.id), enabled: open && editing })
  const [name, setName] = useState("")
  const [nameError, setNameError] = useState<string | null>(null)
  const [checked, setChecked] = useState<Set<string>>(new Set())

  useEffect(() => {
    if (!open) return
    setNameError(null)
    if (!editing) {
      setName("")
      setChecked(new Set())
    } else if (detail.data && tree.data) {
      setName(detail.data.name)
      setChecked(leavesFromRefs(tree.data, detail.data.menus ?? []))
    }
  }, [open, editing, detail.data, tree.data])

  const save = useMutation({
    mutationFn: () => {
      const body = { name: name.trim(), menus: refsFromLeaves(tree.data ?? [], checked) }
      return editing ? roleApi.update(role.id, body) : roleApi.create(body)
    },
    onSuccess: () => {
      toast.success(editing ? t("角色已更新") : t("角色已创建"))
      void queryClient.invalidateQueries({ queryKey: ["roles"] })
      void queryClient.invalidateQueries({ queryKey: ["role", role?.id] })
      onOpenChange(false)
    },
    onError: (e) => toast.error(e instanceof Error ? e.message : t("保存失败")),
  })

  const loading = tree.isLoading || (editing && detail.isLoading)

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent className="w-full gap-0 sm:max-w-lg">
        <SheetHeader>
          <SheetTitle>{readOnly ? t("查看角色") : editing ? t("编辑角色") : t("新建角色")}</SheetTitle>
          <SheetDescription>
            {readOnly ? t("内置角色不可修改。") : t("勾选的菜单决定该角色可见的页面和可调用的接口，修改后立即对拥有该角色的管理员生效。")}
          </SheetDescription>
        </SheetHeader>
        {loading ? (
          <div className="flex flex-col gap-3 p-4">
            {Array.from({ length: 8 }, (_, i) => (
              <Skeleton key={i} className="h-7 w-full" />
            ))}
          </div>
        ) : (
          <form
            id="role-form"
            className="flex min-h-0 flex-1 flex-col gap-4 px-4 pb-4"
            onSubmit={(e) => {
              e.preventDefault()
              if (!name.trim()) {
                setNameError(t("请输入角色名称"))
                return
              }
              if (checked.size === 0) {
                toast.error(t("请至少勾选一个菜单"))
                return
              }
              save.mutate()
            }}
          >
            <Field data-invalid={!!nameError}>
              <FieldLabel htmlFor="role-name">{t("名称")}</FieldLabel>
              <Input
                id="role-name"
                value={name}
                disabled={readOnly}
                aria-invalid={!!nameError}
                onChange={(e) => {
                  setName(e.target.value)
                  setNameError(null)
                }}
              />
              {nameError && <FieldError>{nameError}</FieldError>}
            </Field>
            <Field className="min-h-0 flex-1">
              <FieldLabel>{t("菜单权限")}</FieldLabel>
              <FieldDescription>{t("已选 {count} 项操作", { count: checked.size })}</FieldDescription>
              <div className="min-h-0 flex-1 overflow-y-auto rounded-lg border p-2">
                <MenuTree tree={tree.data ?? []} checked={checked} onChange={setChecked} disabled={readOnly} />
              </div>
            </Field>
          </form>
        )}
        <SheetFooter className="flex-row justify-end border-t">
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            {readOnly ? t("关闭") : t("取消")}
          </Button>
          {!readOnly && (
            <Button type="submit" form="role-form" disabled={save.isPending || loading}>
              {save.isPending && <Spinner />}
              {t("保存")}
            </Button>
          )}
        </SheetFooter>
      </SheetContent>
    </Sheet>
  )
}

export function RolesPage() {
  const queryClient = useQueryClient()
  const { can } = useAuth()
  const multiOrg = useMyOrgs().data?.enabled ?? false
  const [keyword, setKeyword] = useState("")
  const name = useDebouncedValue(keyword, 300)
  const [formOpen, setFormOpen] = useState(false)
  const [editing, setEditing] = useState<RoleRow | null>(null)
  const [pendingDelete, setPendingDelete] = useState<RoleRow | null>(null)

  const grid = useServerGrid<RoleRow>({
    key: ["roles", name],
    fetch: (p, signal) => roleApi.paging({ ...p, name }, signal),
    sortFields: { name: "name", created: "created" },
  })

  const remove = useMutation({
    mutationFn: (r: RoleRow) => roleApi.remove([r.id]),
    onSuccess: () => {
      toast.success(t("角色已删除"))
      setPendingDelete(null)
      void queryClient.invalidateQueries({ queryKey: ["roles"] })
    },
    onError: (e) => toast.error(e instanceof Error ? e.message : t("删除失败")),
  })

  const open = (r: RoleRow | null) => {
    setEditing(r)
    setFormOpen(true)
  }

  const columns = useMemo<ColumnDef<DataGridFeatures, RoleRow>[]>(
    () => [
      {
        accessorKey: "name",
        id: "name",
        header: ({ column }) => <DataGridColumnHeader column={column} title={t("名称")} />,
        cell: ({ row }) => <span className="font-medium">{t(row.original.name)}</span>,
        size: 260,
      },
      {
        accessorKey: "type",
        id: "type",
        header: t("类型"),
        cell: ({ row }) =>
          row.original.type === "default" ? (
            <Badge variant="secondary" size="sm">
              {t("内置")}
            </Badge>
          ) : (
            <Badge variant="info-light" size="sm">
              {t("自定义")}
            </Badge>
          ),
        enableSorting: false,
        size: 100,
      },
      // 开通多组织时区分内置/共享角色与本组织的自定义角色
      ...(multiOrg
        ? [
            {
              id: "scope",
              header: t("范围"),
              cell: ({ row }) =>
                row.original.orgId ? (
                  <Badge variant="primary-light" size="sm">
                    {t("本组织")}
                  </Badge>
                ) : (
                  <Badge variant="secondary" size="sm">
                    {t("内置/共享")}
                  </Badge>
                ),
              enableSorting: false,
              size: 100,
            } satisfies ColumnDef<DataGridFeatures, RoleRow>,
          ]
        : []),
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
            <div className="flex justify-end">
              <DropdownMenu>
                <DropdownMenuTrigger asChild>
                  <Button size="icon-sm" variant="ghost" aria-label={t("{name} 的更多操作", { name: r.name })}>
                    <MoreHorizontalIcon aria-hidden="true" />
                  </Button>
                </DropdownMenuTrigger>
                <DropdownMenuContent align="end">
                  {r.modifiable && can("role-edit") ? (
                    <DropdownMenuItem onSelect={() => open(r)}>
                      <PencilIcon aria-hidden="true" />
                      {t("编辑")}
                    </DropdownMenuItem>
                  ) : (
                    <DropdownMenuItem onSelect={() => open({ ...r, modifiable: false })}>
                      <EyeIcon aria-hidden="true" />
                      {t("查看")}
                    </DropdownMenuItem>
                  )}
                  {r.deletable && can("role-del") && (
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
        size: 60,
      },
    ],
    [can, multiOrg]
  )

  const table = useTable({
    features: dataGridFeatures,
    columns,
    data: grid.rows,
    getRowId: (r: RoleRow) => r.id,
    ...grid.tableOptions,
  })

  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        title={t("角色管理")}
        description={t("为管理员分配可见菜单与操作权限")}
        actions={
          can("role-add") && (
            <Button onClick={() => open(null)}>
              <PlusIcon aria-hidden="true" />
              {t("新建角色")}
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
        emptyMessage={name ? t("没有符合条件的角色") : t("还没有角色")}
        toolbar={
          <SearchInput
            value={keyword}
            onChange={(v) => {
              setKeyword(v)
              grid.resetPage()
            }}
            placeholder={t("搜索角色名称")}
          />
        }
      />
      <RoleFormSheet open={formOpen} onOpenChange={setFormOpen} role={editing} />
      <ConfirmDialog
        open={pendingDelete !== null}
        onOpenChange={(o) => !o && setPendingDelete(null)}
        title={t("删除角色")}
        description={t("确定删除「{name}」？拥有该角色的管理员将失去对应的菜单权限。", { name: pendingDelete?.name ?? "" })}
        confirmText={t("删除")}
        pending={remove.isPending}
        onConfirm={() => pendingDelete && remove.mutate(pendingDelete)}
      />
    </div>
  )
}
