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
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet"
import { Skeleton } from "@/components/ui/skeleton"
import { Spinner } from "@/components/ui/spinner"
import { Switch } from "@/components/ui/switch"
import { useAuth } from "@/features/auth/auth-context"
import { useLicense } from "@/features/settings/use-license"
import { t } from "@/lib/i18n"
import { useDebouncedValue } from "@/lib/use-debounced-value"
import { useServerGrid } from "@/lib/use-server-grid"
import { commandFilterApi, type CommandFilterRow, type CommandFilterRule, type CommandFilterRuleInput } from "./identity-api"

const errMsg = (e: unknown, fallback: string) => (e instanceof Error ? e.message : fallback)

const TYPE_LABEL = { command: t("命令"), regexp: t("正则") } as const

// ── 规则对话框 ──

const ruleSchema = z.object({
  type: z.enum(["command", "regexp"]),
  command: z.string().trim().min(1, t("请填写命令或正则表达式")).max(1000),
  action: z.enum(["reject", "allow", "review", "alert"]),
  priority: z.coerce.number<number>().int(t("请输入整数")).min(0).max(9999),
  enabled: z.boolean(),
})
type RuleValues = z.infer<typeof ruleSchema>
const ACTION_BADGE: Record<string, { label: string; variant: "destructive-light" | "success-light" | "warning-light" | "info-light" }> = {
  reject: { label: t("拒绝"), variant: "destructive-light" },
  allow: { label: t("放行"), variant: "success-light" },
  review: { label: t("复核"), variant: "warning-light" },
  alert: { label: t("告警"), variant: "info-light" },
}

const EMPTY_RULE: RuleValues = { type: "command", command: "", action: "reject", priority: 50, enabled: true }

function RuleDialog({
  filterId,
  rule,
  onOpenChange,
}: {
  filterId: string
  /** null 表示新建 */
  rule: CommandFilterRule | null
  onOpenChange: (o: boolean) => void
}) {
  const queryClient = useQueryClient()
  const { register, control, handleSubmit, formState } = useForm<RuleValues>({
    resolver: zodResolver(ruleSchema),
    defaultValues: rule ? { type: rule.type, command: rule.command, action: rule.action, priority: rule.priority, enabled: rule.enabled } : EMPTY_RULE,
  })
  const type = useWatch({ control, name: "type" })
  const action = useWatch({ control, name: "action" })
  const reviewLocked = useLicense().missing("command_review")
  const save = useMutation({
    mutationFn: (v: RuleValues) => (rule ? commandFilterApi.updateRule(rule.id, v as CommandFilterRuleInput) : commandFilterApi.createRule(filterId, v as CommandFilterRuleInput)),
    onSuccess: () => {
      toast.success(rule ? t("规则已更新") : t("规则已添加"))
      void queryClient.invalidateQueries({ queryKey: ["command-filter", filterId] })
      void queryClient.invalidateQueries({ queryKey: ["command-filters"] })
      onOpenChange(false)
    },
    onError: (e) => toast.error(errMsg(e, t("保存失败"))),
  })

  return (
    <Dialog open onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-md">
        <DialogHeader>
          <DialogTitle>{rule ? t("编辑规则") : t("添加规则")}</DialogTitle>
          <DialogDescription>{t("按优先级从小到大匹配，第一条命中的规则决定拒绝或放行；都不命中时放行。")}</DialogDescription>
        </DialogHeader>
        <form id="rule-form" onSubmit={handleSubmit((v) => save.mutate(v))}>
          <FieldGroup className="gap-5">
            <div className="grid grid-cols-2 gap-3">
              <Controller
                control={control}
                name="type"
                render={({ field }) => (
                  <Field>
                    <FieldLabel htmlFor="rule-type">{t("类型")}</FieldLabel>
                    <Select value={field.value} onValueChange={field.onChange}>
                      <SelectTrigger id="rule-type" className="w-full">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="command">{t("命令")}</SelectItem>
                        <SelectItem value="regexp">{t("正则")}</SelectItem>
                      </SelectContent>
                    </Select>
                  </Field>
                )}
              />
              <Controller
                control={control}
                name="action"
                render={({ field }) => (
                  <Field>
                    <FieldLabel htmlFor="rule-action">{t("动作")}</FieldLabel>
                    <Select value={field.value} onValueChange={field.onChange}>
                      <SelectTrigger id="rule-action" className="w-full">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="reject">{t("拒绝")}</SelectItem>
                        <SelectItem value="allow">{t("放行")}</SelectItem>
                        <SelectItem value="review" disabled={reviewLocked && rule?.action !== "review"}>
                          {t("复核")}
                        </SelectItem>
                        <SelectItem value="alert">{t("告警")}</SelectItem>
                      </SelectContent>
                    </Select>
                  </Field>
                )}
              />
            </div>
            {(action === "review" || action === "alert") && (
              <p className="text-muted-foreground -mt-2 text-xs">
                {action === "review" ? t("命令暂停执行，审批通过后继续；驳回或超时则拦截。") : reviewLocked ? t("命令照常执行，同时通知超级管理员。") : t("命令照常执行，同时通知审批人。")}
              </p>
            )}
            <Field data-invalid={!!formState.errors.command}>
              <FieldLabel htmlFor="rule-command">{type === "regexp" ? t("正则表达式") : t("命令")}</FieldLabel>
              <Input id="rule-command" className="font-mono" autoComplete="off" {...register("command")} aria-invalid={!!formState.errors.command} />
              <FieldDescription>
                {type === "regexp"
                  ? t("匹配整条命令，如 ^rm\\s+-rf。语法为 Go 正则（RE2）。")
                  : t("与命令开头的词完全一致时命中，如 reboot、rm -rf；管道和 ; && || 连接的每一段、sudo 之后的命令都会检查。")}
              </FieldDescription>
              <FieldError errors={[formState.errors.command]} />
            </Field>
            <div className="grid grid-cols-2 gap-3">
              <Field data-invalid={!!formState.errors.priority}>
                <FieldLabel htmlFor="rule-priority">{t("优先级")}</FieldLabel>
                <Input id="rule-priority" type="number" min={0} max={9999} {...register("priority")} aria-invalid={!!formState.errors.priority} />
                <FieldDescription>{t("数字越小越先匹配")}</FieldDescription>
                <FieldError errors={[formState.errors.priority]} />
              </Field>
              <Controller
                control={control}
                name="enabled"
                render={({ field }) => (
                  <Field orientation="horizontal" className="gap-2 self-center">
                    <Switch id="rule-enabled" checked={field.value} onCheckedChange={field.onChange} />
                    <FieldLabel htmlFor="rule-enabled" className="font-normal">
                      {t("启用")}
                    </FieldLabel>
                  </Field>
                )}
              />
            </div>
          </FieldGroup>
        </form>
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            {t("取消")}
          </Button>
          <Button type="submit" form="rule-form" disabled={save.isPending}>
            {save.isPending && <Spinner />}
            {t("保存")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

// ── 规则表 ──

function RulesPanel({ filterId, canEdit }: { filterId: string; canEdit: boolean }) {
  const queryClient = useQueryClient()
  const detail = useQuery({ queryKey: ["command-filter", filterId], queryFn: () => commandFilterApi.get(filterId) })
  const [dialog, setDialog] = useState<{ rule: CommandFilterRule | null } | null>(null)
  const [pendingDelete, setPendingDelete] = useState<CommandFilterRule | null>(null)
  const refresh = () => {
    void queryClient.invalidateQueries({ queryKey: ["command-filter", filterId] })
    void queryClient.invalidateQueries({ queryKey: ["command-filters"] })
  }
  const toggle = useMutation({
    mutationFn: (r: CommandFilterRule) => commandFilterApi.updateRule(r.id, { type: r.type, command: r.command, action: r.action, priority: r.priority, enabled: !r.enabled }),
    onSuccess: refresh,
    onError: (e) => toast.error(errMsg(e, t("保存失败"))),
  })
  const remove = useMutation({
    mutationFn: (r: CommandFilterRule) => commandFilterApi.removeRule(r.id),
    onSuccess: () => {
      toast.success(t("规则已删除"))
      setPendingDelete(null)
      refresh()
    },
    onError: (e) => toast.error(errMsg(e, t("删除失败"))),
  })

  const columns = useMemo<ColumnDef<DataGridFeatures, CommandFilterRule>[]>(
    () => [
      {
        accessorKey: "priority",
        id: "priority",
        header: t("优先级"),
        cell: ({ row }) => <span className="tabular-nums">{row.original.priority}</span>,
        enableSorting: false,
        size: 70,
      },
      {
        accessorKey: "type",
        id: "type",
        header: t("类型"),
        cell: ({ row }) => (
          <Badge variant="secondary" size="sm">
            {TYPE_LABEL[row.original.type]}
          </Badge>
        ),
        enableSorting: false,
        size: 70,
      },
      {
        accessorKey: "command",
        id: "command",
        header: t("内容"),
        cell: ({ row }) => (
          <code className={`font-mono text-xs break-all ${row.original.enabled ? "" : "text-muted-foreground line-through"}`}>{row.original.command}</code>
        ),
        enableSorting: false,
        size: 220,
      },
      {
        accessorKey: "action",
        id: "action",
        header: t("动作"),
        cell: ({ row }) => {
          const a = ACTION_BADGE[row.original.action] ?? ACTION_BADGE.allow
          return (
            <Badge variant={a.variant} size="sm">
              {a.label}
            </Badge>
          )
        },
        enableSorting: false,
        size: 70,
      },
      {
        accessorKey: "enabled",
        id: "enabled",
        header: t("启用"),
        cell: ({ row }) => (
          <Switch
            checked={row.original.enabled}
            disabled={!canEdit || toggle.isPending}
            onCheckedChange={() => toggle.mutate(row.original)}
            aria-label={row.original.enabled ? t("停用规则 {command}", { command: row.original.command }) : t("启用规则 {command}", { command: row.original.command })}
          />
        ),
        enableSorting: false,
        size: 60,
      },
      {
        id: "actions",
        header: () => <span className="sr-only">{t("操作")}</span>,
        cell: ({ row }) =>
          canEdit && (
            <div className="flex justify-end gap-1">
              <Button size="icon-sm" variant="ghost" aria-label={t("编辑规则 {command}", { command: row.original.command })} onClick={() => setDialog({ rule: row.original })}>
                <PencilIcon aria-hidden="true" />
              </Button>
              <Button size="icon-sm" variant="ghost" aria-label={t("删除规则 {command}", { command: row.original.command })} onClick={() => setPendingDelete(row.original)}>
                <Trash2Icon aria-hidden="true" />
              </Button>
            </div>
          ),
        enableSorting: false,
        size: 80,
      },
    ],
    [canEdit, toggle]
  )
  const rules = detail.data?.rules ?? []
  const table = useTable({ features: dataGridFeatures, columns, data: rules, getRowId: (r: CommandFilterRule) => r.id })

  return (
    <div className="flex flex-col gap-3">
      <div className="flex items-center justify-between gap-2">
        <h3 className="text-sm font-medium">{t("规则")}</h3>
        {canEdit && (
          <Button size="sm" variant="outline" onClick={() => setDialog({ rule: null })}>
            <PlusIcon aria-hidden="true" />
            {t("添加规则")}
          </Button>
        )}
      </div>
      <GridPanel
        table={table}
        total={rules.length}
        isLoading={detail.isLoading}
        error={detail.error}
        onRetry={() => void detail.refetch()}
        emptyMessage={t("还没有规则，此过滤器不会拦截任何命令")}
      />
      {dialog && <RuleDialog key={dialog.rule?.id ?? "new"} filterId={filterId} rule={dialog.rule} onOpenChange={(o) => !o && setDialog(null)} />}
      <ConfirmDialog
        open={pendingDelete !== null}
        onOpenChange={(o) => !o && setPendingDelete(null)}
        title={t("删除规则")}
        description={t("确定删除规则「{command}」？已打开的会话不受影响，新会话按修改后的规则检查。", { command: pendingDelete?.command ?? "" })}
        confirmText={t("删除")}
        pending={remove.isPending}
        onConfirm={() => pendingDelete && remove.mutate(pendingDelete)}
      />
    </div>
  )
}

// ── 过滤器抽屉 ──

const nameSchema = z.object({ name: z.string().trim().min(1, t("请输入名称")).max(200) })
type NameValues = z.infer<typeof nameSchema>

function CommandFilterSheet({ open, onOpenChange, id, onCreated }: { open: boolean; onOpenChange: (o: boolean) => void; id: string | null; onCreated: (id: string) => void }) {
  const queryClient = useQueryClient()
  const { can } = useAuth()
  const editing = Boolean(id)
  const detail = useQuery({ queryKey: ["command-filter", id], queryFn: () => commandFilterApi.get(id as string), enabled: open && editing })
  const { register, handleSubmit, reset, formState } = useForm<NameValues>({ resolver: zodResolver(nameSchema), defaultValues: { name: "" } })

  useEffect(() => {
    if (!open) return
    if (!editing) reset({ name: "" })
    else if (detail.data) reset({ name: detail.data.name })
  }, [open, editing, detail.data, reset])

  const save = useMutation({
    mutationFn: async (v: NameValues) => {
      if (editing) {
        await commandFilterApi.update(id as string, v.name)
        return id as string
      }
      return (await commandFilterApi.create(v.name)).id
    },
    onSuccess: (savedId) => {
      void queryClient.invalidateQueries({ queryKey: ["command-filters"] })
      void queryClient.invalidateQueries({ queryKey: ["command-filter", savedId] })
      if (editing) toast.success(t("名称已保存"))
      else {
        toast.success(t("过滤器已创建，请添加规则"))
        onCreated(savedId)
      }
    },
    onError: (e) => toast.error(errMsg(e, t("保存失败"))),
  })
  const canEditRules = can("command-filter-edit")

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent className="w-full gap-0 sm:max-w-2xl">
        <SheetHeader>
          <SheetTitle>{editing ? (detail.data?.name ?? t("命令过滤器")) : t("新建命令过滤器")}</SheetTitle>
          <SheetDescription>{t("在资产授权时选用，限制 SSH 终端（Web 终端与内置 SSH）中可执行的命令。修改只对新打开的会话生效。")}</SheetDescription>
        </SheetHeader>
        <div className="flex min-h-0 flex-1 flex-col gap-6 overflow-y-auto px-4 pb-4">
          {editing && detail.isLoading ? (
            <Skeleton className="h-9 w-full" />
          ) : (
            <form className="flex items-end gap-2" onSubmit={handleSubmit((v) => save.mutate(v))}>
              <Field className="flex-1" data-invalid={!!formState.errors.name}>
                <FieldLabel htmlFor="command-filter-name">{t("名称")}</FieldLabel>
                <Input id="command-filter-name" {...register("name")} aria-invalid={!!formState.errors.name} disabled={editing && !canEditRules} />
                <FieldError errors={[formState.errors.name]} />
              </Field>
              {(!editing || canEditRules) && (
                <Button type="submit" disabled={save.isPending}>
                  {save.isPending && <Spinner />}
                  {editing ? t("保存名称") : t("创建")}
                </Button>
              )}
            </form>
          )}
          {id && <RulesPanel filterId={id} canEdit={canEditRules} />}
        </div>
      </SheetContent>
    </Sheet>
  )
}

// ── 列表页 ──

export function CommandFiltersPage() {
  const queryClient = useQueryClient()
  const { can } = useAuth()
  const [keyword, setKeyword] = useState("")
  const name = useDebouncedValue(keyword, 300)
  const [sheetOpen, setSheetOpen] = useState(false)
  const [editingId, setEditingId] = useState<string | null>(null)
  const [pendingDelete, setPendingDelete] = useState<CommandFilterRow[] | null>(null)

  const grid = useServerGrid<CommandFilterRow>({
    key: ["command-filters", name],
    fetch: (p, signal) => commandFilterApi.paging({ ...p, name }, signal),
    sortFields: { name: "name", created: "created" },
  })

  const remove = useMutation({
    mutationFn: (rows: CommandFilterRow[]) => commandFilterApi.remove(rows.map((r) => r.id)),
    onSuccess: (_, rows) => {
      toast.success(t("已删除 {count} 个过滤器", { count: rows.length }))
      grid.setRowSelection({})
      setPendingDelete(null)
      void queryClient.invalidateQueries({ queryKey: ["command-filters"] })
    },
    onError: (e) => toast.error(errMsg(e, t("删除失败"))),
  })

  const openSheet = (id: string | null) => {
    setEditingId(id)
    setSheetOpen(true)
  }

  const columns = useMemo<ColumnDef<DataGridFeatures, CommandFilterRow>[]>(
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
          <button type="button" className="font-medium hover:underline" onClick={() => openSheet(row.original.id)}>
            {row.original.name}
          </button>
        ),
        size: 220,
      },
      {
        accessorKey: "ruleCount",
        id: "ruleCount",
        header: t("规则数"),
        cell: ({ row }) => <span className="tabular-nums">{row.original.ruleCount}</span>,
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
                <DropdownMenuItem onSelect={() => openSheet(row.original.id)}>
                  <PencilIcon aria-hidden="true" />
                  {can("command-filter-edit") ? t("编辑规则") : t("查看规则")}
                </DropdownMenuItem>
                {can("command-filter-del") && (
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
    getRowId: (r: CommandFilterRow) => r.id,
    enableRowSelection: true,
    ...grid.tableOptions,
  })
  const selected = grid.selected((r) => r.id)

  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        title={t("命令过滤")}
        description={t("在资产授权时绑定，拦截 SSH 终端中执行的危险命令")}
        actions={
          can("command-filter-add") && (
            <Button onClick={() => openSheet(null)}>
              <PlusIcon aria-hidden="true" />
              {t("新建过滤器")}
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
        emptyMessage={name ? t("没有符合条件的过滤器") : t("还没有命令过滤器")}
        toolbar={
          <>
            <SearchInput
              value={keyword}
              onChange={(v) => {
                setKeyword(v)
                grid.resetPage()
              }}
              placeholder={t("搜索过滤器名称")}
            />
            {selected.length > 0 && can("command-filter-del") && (
              <Button variant="outline" className="sm:ml-auto" onClick={() => setPendingDelete(selected)}>
                <Trash2Icon aria-hidden="true" />
                {t("删除所选（{count}）", { count: selected.length })}
              </Button>
            )}
          </>
        }
      />
      <CommandFilterSheet open={sheetOpen} onOpenChange={setSheetOpen} id={editingId} onCreated={setEditingId} />
      <ConfirmDialog
        open={pendingDelete !== null}
        onOpenChange={(o) => !o && setPendingDelete(null)}
        title={t("删除命令过滤器")}
        description={
          pendingDelete?.length === 1
            ? t("确定删除「{name}」及其全部规则？正被资产授权使用的过滤器不能删除。", { name: pendingDelete[0].name })
            : t("确定删除所选的 {count} 个过滤器及其全部规则？正被资产授权使用的过滤器不能删除。", { count: pendingDelete?.length ?? 0 })
        }
        confirmText={t("删除")}
        pending={remove.isPending}
        onConfirm={() => pendingDelete && remove.mutate(pendingDelete)}
      />
    </div>
  )
}
