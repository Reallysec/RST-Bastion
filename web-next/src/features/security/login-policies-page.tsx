// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { useEffect, useMemo, useState } from "react"
import { Controller, useForm } from "react-hook-form"
import { zodResolver } from "@hookform/resolvers/zod"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { type ColumnDef, useTable } from "@tanstack/react-table"
import { MoreHorizontalIcon, PencilIcon, PlusIcon, Trash2Icon, UsersIcon } from "lucide-react"
import { toast } from "sonner"
import { z } from "zod"

import { ConfirmDialog } from "@/components/confirm-dialog"
import { GridPanel } from "@/components/grid-panel"
import { MultiSelect } from "@/components/multi-select"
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
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group"
import { Sheet, SheetContent, SheetDescription, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet"
import { Skeleton } from "@/components/ui/skeleton"
import { Spinner } from "@/components/ui/spinner"
import { Switch } from "@/components/ui/switch"
import { Textarea } from "@/components/ui/textarea"
import { useAuth } from "@/features/auth/auth-context"
import { userApi } from "@/features/identity/identity-api"
import { useLicense } from "@/features/settings/use-license"
import { api, type Page } from "@/lib/api"
import { t } from "@/lib/i18n"
import { useDebouncedValue } from "@/lib/use-debounced-value"
import { useServerGrid } from "@/lib/use-server-grid"
import { parsePeriods, toPeriods, WeekTimeGrid, type TimePeriod } from "./week-time-grid"

type Policy = {
  id: string
  name: string
  ipGroup: string
  priority: number
  enabled: boolean
  rule: "allow" | "reject" | string
  timePeriod?: TimePeriod[] | null
}
type BoundUser = { id: string; username: string; nickname: string }

const policyApi = {
  paging: (q: Record<string, string | number | undefined>, signal?: AbortSignal) =>
    api.get<Page<Policy>>("/login-policies/paging", q, signal),
  get: (id: string) => api.get<Policy>(`/login-policies/${id}`),
  create: (v: unknown) => api.post<string>("/login-policies", v),
  update: (id: string, v: unknown) => api.put<string>(`/login-policies/${id}`, v),
  remove: (id: string) => api.del<null>(`/login-policies/${encodeURIComponent(id)}`),
  users: (id: string, q: Record<string, number>, signal?: AbortSignal) =>
    api.get<Page<BoundUser>>(`/login-policies/${id}/users/paging`, q, signal),
  userIds: (id: string) => api.get<string[]>(`/login-policies/${id}/users/id`),
  bind: (id: string, userIds: string[]) => api.post<null>(`/login-policies/${id}/bind`, userIds.map((userId) => ({ userId }))),
  unbind: (id: string, userIds: string[]) => api.post<null>(`/login-policies/${id}/unbind`, userIds.map((userId) => ({ userId }))),
}

const schema = z.object({
  name: z.string().trim().min(1, t("请输入名称")).max(200),
  priority: z.coerce.number<string | number>().int(t("请输入整数")).min(1, t("最小为 1")).max(100000),
  ipGroup: z.string().trim().min(1, t("请输入 IP，0.0.0.0 表示所有地址")),
  rule: z.enum(["allow", "reject", "review"]),
  enabled: z.boolean(),
})
type FormInput = z.input<typeof schema>
type FormValues = z.output<typeof schema>
const EMPTY: FormInput = { name: "", priority: 50, ipGroup: "0.0.0.0", rule: "reject", enabled: true }

function PolicyFormSheet({ open, onOpenChange, id }: { open: boolean; onOpenChange: (o: boolean) => void; id: string | null }) {
  const queryClient = useQueryClient()
  const editing = Boolean(id)
  const detail = useQuery({ queryKey: ["login-policy", id], queryFn: () => policyApi.get(id as string), enabled: open && editing })
  const { register, control, handleSubmit, reset, formState } = useForm<FormInput, unknown, FormValues>({
    resolver: zodResolver(schema),
    defaultValues: EMPTY,
  })
  const [grid, setGrid] = useState(() => parsePeriods([]))
  const reviewLocked = useLicense().missing("tickets")

  useEffect(() => {
    if (!open) return
    if (!editing) {
      reset(EMPTY)
      setGrid(parsePeriods([]))
    } else if (detail.data) {
      const d = detail.data
      reset({ name: d.name, priority: d.priority, ipGroup: d.ipGroup, rule: d.rule === "allow" || d.rule === "review" ? d.rule : "reject", enabled: d.enabled })
      setGrid(parsePeriods(d.timePeriod))
    }
  }, [open, editing, detail.data, reset])

  const save = useMutation({
    mutationFn: (v: FormValues) => {
      const body = { ...v, timePeriod: toPeriods(grid) }
      return editing ? policyApi.update(id as string, body) : policyApi.create(body)
    },
    onSuccess: () => {
      toast.success(editing ? t("策略已更新") : t("策略已创建"))
      void queryClient.invalidateQueries({ queryKey: ["login-policies"] })
      void queryClient.invalidateQueries({ queryKey: ["login-policy", id] })
      onOpenChange(false)
    },
    onError: (e) => toast.error(e instanceof Error ? e.message : t("保存失败")),
  })
  const loading = editing && detail.isLoading

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent className="w-full gap-0 sm:max-w-2xl">
        <SheetHeader>
          <SheetTitle>{editing ? t("编辑登录策略") : t("新建登录策略")}</SheetTitle>
          <SheetDescription>
            {t("绑定到用户后在登录时生效。多条策略按优先级匹配（数字越小越优先），都不命中时允许登录。")}
          </SheetDescription>
        </SheetHeader>
        {loading ? (
          <div className="flex flex-col gap-4 p-4">
            {Array.from({ length: 5 }, (_, i) => (
              <Skeleton key={i} className="h-9 w-full" />
            ))}
          </div>
        ) : (
          <form id="policy-form" className="min-h-0 flex-1 overflow-y-auto px-4 pb-4" onSubmit={handleSubmit((v) => save.mutate(v))}>
            <FieldGroup className="gap-4">
              <div className="grid grid-cols-[1fr_8rem] gap-3">
                <Field data-invalid={!!formState.errors.name}>
                  <FieldLabel htmlFor="lp-name">{t("名称")}</FieldLabel>
                  <Input id="lp-name" {...register("name")} aria-invalid={!!formState.errors.name} />
                  <FieldError errors={[formState.errors.name]} />
                </Field>
                <Field data-invalid={!!formState.errors.priority}>
                  <FieldLabel htmlFor="lp-priority">{t("优先级")}</FieldLabel>
                  <Input id="lp-priority" inputMode="numeric" {...register("priority")} aria-invalid={!!formState.errors.priority} />
                  <FieldError errors={[formState.errors.priority]} />
                </Field>
              </div>
              <Field data-invalid={!!formState.errors.ipGroup}>
                <FieldLabel htmlFor="lp-ip">{t("IP 地址")}</FieldLabel>
                <Textarea id="lp-ip" rows={2} className="font-mono text-xs" {...register("ipGroup")} aria-invalid={!!formState.errors.ipGroup} />
                <FieldDescription>{t("逗号分隔，支持单个 IP、CIDR（10.0.0.0/8）、范围（192.168.1.1-192.168.1.100）与 IPv6；0.0.0.0 表示所有地址。")}</FieldDescription>
                <FieldError errors={[formState.errors.ipGroup]} />
              </Field>
              <div className="flex flex-wrap items-center gap-6">
                <Field className="w-auto">
                  <FieldLabel>{t("规则")}</FieldLabel>
                  <Controller
                    control={control}
                    name="rule"
                    render={({ field }) => (
                      <RadioGroup value={field.value} onValueChange={field.onChange} className="flex gap-4">
                        {[
                          { v: "reject", l: t("拒绝登录") },
                          { v: "allow", l: t("允许登录") },
                          { v: "review", l: t("需要审批") },
                        ].map((o) => (
                          <Field key={o.v} orientation="horizontal" className="w-auto gap-2">
                            <RadioGroupItem value={o.v} id={`lp-rule-${o.v}`} disabled={o.v === "review" && reviewLocked && detail.data?.rule !== "review"} />
                            <FieldLabel htmlFor={`lp-rule-${o.v}`} className="font-normal">
                              {o.l}
                            </FieldLabel>
                          </Field>
                        ))}
                      </RadioGroup>
                    )}
                  />
                </Field>
                <Controller
                  control={control}
                  name="enabled"
                  render={({ field }) => (
                    <Field orientation="horizontal" className="w-auto">
                      <Switch id="lp-enabled" checked={field.value} onCheckedChange={field.onChange} />
                      <FieldLabel htmlFor="lp-enabled" className="font-normal">
                        {t("启用")}
                      </FieldLabel>
                    </Field>
                  )}
                />
              </div>
              <Field>
                <FieldLabel>{t("生效时段")}</FieldLabel>
                <FieldDescription>{t("选中的时段内按“规则”处理；不选任何时段表示不限制时间，只按 IP 判断。")}</FieldDescription>
                <WeekTimeGrid value={grid} onChange={setGrid} />
              </Field>
            </FieldGroup>
          </form>
        )}
        <SheetFooter className="flex-row justify-end border-t">
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            {t("取消")}
          </Button>
          <Button type="submit" form="policy-form" disabled={save.isPending || loading}>
            {save.isPending && <Spinner />}
            {t("保存")}
          </Button>
        </SheetFooter>
      </SheetContent>
    </Sheet>
  )
}

function PolicyUsersSheet({ policy, onOpenChange }: { policy: Policy; onOpenChange: (o: boolean) => void }) {
  const queryClient = useQueryClient()
  const { can } = useAuth()
  const [picked, setPicked] = useState<string[]>([])
  const baseKey = ["login-policy-users", policy.id]
  const grid = useServerGrid<BoundUser>({
    key: [...baseKey, "list"],
    fetch: (p, signal) => policyApi.users(policy.id, { pageIndex: p.pageIndex, pageSize: p.pageSize }, signal),
  })
  const boundIds = useQuery({ queryKey: [...baseKey, "ids"], queryFn: () => policyApi.userIds(policy.id) })
  const users = useQuery({ queryKey: ["users", "all"], queryFn: userApi.all })
  const options = useMemo(() => {
    const taken = new Set(boundIds.data ?? [])
    return (users.data ?? []).filter((u) => !taken.has(u.id)).map((u) => ({ value: u.id, label: u.nickname }))
  }, [users.data, boundIds.data])
  const refresh = () => void queryClient.invalidateQueries({ queryKey: baseKey })

  const bind = useMutation({
    mutationFn: () => policyApi.bind(policy.id, picked),
    onSuccess: () => {
      toast.success(t("已绑定 {count} 个用户", { count: picked.length }))
      setPicked([])
      refresh()
    },
    onError: (e) => toast.error(e instanceof Error ? e.message : t("绑定失败")),
  })
  const unbind = useMutation({
    mutationFn: (userId: string) => policyApi.unbind(policy.id, [userId]),
    onSuccess: () => {
      toast.success(t("已解绑"))
      refresh()
    },
    onError: (e) => toast.error(e instanceof Error ? e.message : t("解绑失败")),
  })

  const columns = useMemo<ColumnDef<DataGridFeatures, BoundUser>[]>(
    () => [
      { accessorKey: "username", id: "username", header: t("账号@@username"), enableSorting: false, size: 160 },
      { accessorKey: "nickname", id: "nickname", header: t("昵称"), enableSorting: false, size: 200 },
      {
        id: "actions",
        header: () => <span className="sr-only">{t("操作")}</span>,
        cell: ({ row }) =>
          can("login-policy-unbind-user") || can("login-policy-bind-user") ? (
            <div className="flex justify-end">
              <Button
                size="icon-sm"
                variant="ghost"
                aria-label={t("解绑 {name}", { name: row.original.nickname })}
                disabled={unbind.isPending}
                onClick={() => unbind.mutate(row.original.id)}
              >
                <Trash2Icon aria-hidden="true" />
              </Button>
            </div>
          ) : null,
        enableSorting: false,
        size: 50,
      },
    ],
    [can, unbind]
  )
  const table = useTable({ features: dataGridFeatures, columns, data: grid.rows, getRowId: (r: BoundUser) => r.id, ...grid.tableOptions })

  return (
    <Sheet open onOpenChange={onOpenChange}>
      <SheetContent className="w-full gap-0 sm:max-w-2xl">
        <SheetHeader>
          <SheetTitle>{t("「{name}」绑定的用户", { name: policy.name })}</SheetTitle>
          <SheetDescription>{t("只有绑定了该策略的用户登录时才会检查。")}</SheetDescription>
        </SheetHeader>
        <div className="flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto px-4 pb-4">
          {can("login-policy-bind-user") && (
            <div className="flex flex-col gap-3 sm:flex-row sm:items-end">
              <Field className="min-w-0 flex-1">
                <FieldLabel htmlFor="lp-bind">{t("添加用户")}</FieldLabel>
                <MultiSelect
                  id="lp-bind"
                  options={options}
                  value={picked}
                  onChange={setPicked}
                  loading={users.isLoading || boundIds.isLoading}
                  placeholder={t("选择用户")}
                />
              </Field>
              <Button disabled={picked.length === 0 || bind.isPending} onClick={() => bind.mutate()}>
                {bind.isPending && <Spinner />}
                {t("绑定")}
              </Button>
            </div>
          )}
          <GridPanel
            table={table}
            total={grid.total}
            isLoading={grid.isLoading}
            error={grid.query.error}
            onRetry={() => void grid.query.refetch()}
            emptyMessage={t("还没有绑定用户")}
          />
        </div>
      </SheetContent>
    </Sheet>
  )
}

export function LoginPoliciesPage() {
  const queryClient = useQueryClient()
  const { can } = useAuth()
  const [keyword, setKeyword] = useState("")
  const name = useDebouncedValue(keyword, 300)
  const [formOpen, setFormOpen] = useState(false)
  const [editingId, setEditingId] = useState<string | null>(null)
  const [binding, setBinding] = useState<Policy | null>(null)
  const [pendingDelete, setPendingDelete] = useState<Policy | null>(null)

  const grid = useServerGrid<Policy>({
    key: ["login-policies", name],
    fetch: (p, signal) => policyApi.paging({ ...p, name }, signal),
    sortFields: { name: "name", priority: "priority" },
  })
  const remove = useMutation({
    mutationFn: (p: Policy) => policyApi.remove(p.id),
    onSuccess: () => {
      toast.success(t("策略已删除"))
      setPendingDelete(null)
      void queryClient.invalidateQueries({ queryKey: ["login-policies"] })
    },
    onError: (e) => toast.error(e instanceof Error ? e.message : t("删除失败")),
  })

  const columns = useMemo<ColumnDef<DataGridFeatures, Policy>[]>(
    () => [
      {
        accessorKey: "name",
        id: "name",
        header: ({ column }) => <DataGridColumnHeader column={column} title={t("名称")} />,
        cell: ({ row }) => <span className="font-medium">{row.original.name}</span>,
        size: 180,
      },
      {
        accessorKey: "ipGroup",
        id: "ipGroup",
        header: t("IP 地址"),
        cell: ({ row }) => (
          <span className="block truncate font-mono text-xs" title={row.original.ipGroup}>
            {row.original.ipGroup}
          </span>
        ),
        enableSorting: false,
        size: 240,
      },
      {
        accessorKey: "rule",
        id: "rule",
        header: t("规则"),
        cell: ({ row }) =>
          row.original.rule === "allow" ? (
            <Badge variant="success-light" size="sm">
              {t("允许")}
            </Badge>
          ) : row.original.rule === "review" ? (
            <Badge variant="warning-light" size="sm">
              {t("审批")}
            </Badge>
          ) : (
            <Badge variant="destructive-light" size="sm">
              {t("拒绝")}
            </Badge>
          ),
        enableSorting: false,
        size: 80,
      },
      {
        accessorKey: "priority",
        id: "priority",
        header: ({ column }) => <DataGridColumnHeader column={column} title={t("优先级")} />,
        cell: ({ row }) => <span className="tabular-nums">{row.original.priority}</span>,
        size: 90,
      },
      {
        accessorKey: "enabled",
        id: "enabled",
        header: t("状态"),
        cell: ({ row }) =>
          row.original.enabled ? (
            <Badge variant="success-light" size="sm">
              {t("启用")}
            </Badge>
          ) : (
            <span className="text-muted-foreground text-xs">{t("停用")}</span>
          ),
        enableSorting: false,
        size: 80,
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
                {can("login-policy-detail") && (
                  <DropdownMenuItem onSelect={() => setBinding(row.original)}>
                    <UsersIcon aria-hidden="true" />
                    {t("绑定用户")}
                  </DropdownMenuItem>
                )}
                {can("login-policy-edit") && (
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
                {can("login-policy-del") && (
                  <>
                    <DropdownMenuSeparator />
                    <DropdownMenuItem variant="destructive" onSelect={() => setPendingDelete(row.original)}>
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
  const table = useTable({ features: dataGridFeatures, columns, data: grid.rows, getRowId: (r: Policy) => r.id, ...grid.tableOptions })

  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        title={t("登录策略")}
        description={t("按来源 IP 与时段限制指定用户登录")}
        actions={
          can("login-policy-add") && (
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
        emptyMessage={name ? t("没有符合条件的策略") : t("还没有登录策略")}
        toolbar={
          <SearchInput
            value={keyword}
            onChange={(v) => {
              setKeyword(v)
              grid.resetPage()
            }}
            placeholder={t("搜索策略名称")}
          />
        }
      />
      <PolicyFormSheet open={formOpen} onOpenChange={setFormOpen} id={editingId} />
      {binding && <PolicyUsersSheet policy={binding} onOpenChange={(o) => !o && setBinding(null)} />}
      <ConfirmDialog
        open={pendingDelete !== null}
        onOpenChange={(o) => !o && setPendingDelete(null)}
        title={t("删除登录策略")}
        description={t("确定删除「{name}」？绑定的用户将不再受此策略限制。", { name: pendingDelete?.name ?? "" })}
        confirmText={t("删除")}
        pending={remove.isPending}
        onConfirm={() => pendingDelete && remove.mutate(pendingDelete)}
      />
    </div>
  )
}
