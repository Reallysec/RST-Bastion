// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { useEffect, useMemo, useState } from "react"
import { Controller, useForm } from "react-hook-form"
import { zodResolver } from "@hookform/resolvers/zod"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { type ColumnDef, useTable } from "@tanstack/react-table"
import { AlertTriangleIcon, MoreHorizontalIcon, PencilIcon, PlusIcon, Trash2Icon } from "lucide-react"
import { toast } from "sonner"
import { z } from "zod"

import { ConfirmDialog } from "@/components/confirm-dialog"
import { GridPanel } from "@/components/grid-panel"
import { PageHeader } from "@/components/page-header"
import { SearchInput } from "@/components/search-input"
import { Alert, AlertDescription } from "@/components/reui/alert"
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
import { useAuth } from "@/features/auth/auth-context"
import { api, type Page } from "@/lib/api"
import { t, translateMessage } from "@/lib/i18n"
import { useDebouncedValue } from "@/lib/use-debounced-value"
import { useServerGrid } from "@/lib/use-server-grid"

type Rule = { id: string; rule: "allow" | "reject" | string; ip: string; source: string; priority: number }

const ruleApi = {
  paging: (q: Record<string, string | number | undefined>, signal?: AbortSignal) => api.get<Page<Rule>>("/securities/paging", q, signal),
  get: (id: string) => api.get<Rule>(`/securities/${id}`),
  create: (v: unknown) => api.post<unknown>("/securities", v),
  update: (id: string, v: unknown) => api.put<null>(`/securities/${id}`, v),
  remove: (id: string) => api.del<null>(`/securities/${encodeURIComponent(id)}`),
}

const schema = z.object({
  ip: z.string().trim().min(1, t("请输入 IP")),
  rule: z.enum(["allow", "reject"]),
  priority: z.coerce.number<string | number>().int(t("请输入整数")).min(1, t("最小为 1")).max(100000),
})
type FormInput = z.input<typeof schema>
type FormValues = z.output<typeof schema>
const EMPTY: FormInput = { ip: "", rule: "reject", priority: 50 }

function RuleFormSheet({ open, onOpenChange, id }: { open: boolean; onOpenChange: (o: boolean) => void; id: string | null }) {
  const queryClient = useQueryClient()
  const editing = Boolean(id)
  const detail = useQuery({ queryKey: ["security", id], queryFn: () => ruleApi.get(id as string), enabled: open && editing })
  const { register, control, handleSubmit, reset, formState } = useForm<FormInput, unknown, FormValues>({
    resolver: zodResolver(schema),
    defaultValues: EMPTY,
  })
  useEffect(() => {
    if (!open) return
    if (!editing) reset(EMPTY)
    else if (detail.data) reset({ ip: detail.data.ip, rule: detail.data.rule === "allow" ? "allow" : "reject", priority: detail.data.priority })
  }, [open, editing, detail.data, reset])

  const save = useMutation({
    mutationFn: (v: FormValues) => (editing ? ruleApi.update(id as string, v) : ruleApi.create(v)),
    onSuccess: () => {
      toast.success(editing ? t("规则已更新") : t("规则已创建"))
      void queryClient.invalidateQueries({ queryKey: ["securities"] })
      void queryClient.invalidateQueries({ queryKey: ["security", id] })
      onOpenChange(false)
    },
    onError: (e) => toast.error(e instanceof Error ? e.message : t("保存失败")),
  })
  const loading = editing && detail.isLoading

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent className="w-full gap-0 sm:max-w-md">
        <SheetHeader>
          <SheetTitle>{editing ? t("编辑访问规则") : t("新建访问规则")}</SheetTitle>
          <SheetDescription>{t("对所有请求生效（Web 与内置 SSH 服务），保存后立即生效。")}</SheetDescription>
        </SheetHeader>
        {loading ? (
          <div className="flex flex-col gap-4 p-4">
            <Skeleton className="h-9 w-full" />
            <Skeleton className="h-9 w-full" />
          </div>
        ) : (
          <form id="security-form" className="min-h-0 flex-1 overflow-y-auto px-4 pb-4" onSubmit={handleSubmit((v) => save.mutate(v))}>
            <FieldGroup className="gap-4">
              <Field data-invalid={!!formState.errors.ip}>
                <FieldLabel htmlFor="sec-ip">{t("IP 地址")}</FieldLabel>
                <Input id="sec-ip" className="font-mono" {...register("ip")} aria-invalid={!!formState.errors.ip} />
                <FieldDescription>{t("单个 IP、CIDR、范围或逗号分隔的多个条目，支持 IPv6。")}</FieldDescription>
                <FieldError errors={[formState.errors.ip]} />
              </Field>
              <Field>
                <FieldLabel>{t("规则")}</FieldLabel>
                <Controller
                  control={control}
                  name="rule"
                  render={({ field }) => (
                    <RadioGroup value={field.value} onValueChange={field.onChange} className="flex gap-4">
                      {[
                        { v: "reject", l: t("拒绝访问") },
                        { v: "allow", l: t("允许访问") },
                      ].map((o) => (
                        <Field key={o.v} orientation="horizontal" className="w-auto gap-2">
                          <RadioGroupItem value={o.v} id={`sec-rule-${o.v}`} />
                          <FieldLabel htmlFor={`sec-rule-${o.v}`} className="font-normal">
                            {o.l}
                          </FieldLabel>
                        </Field>
                      ))}
                    </RadioGroup>
                  )}
                />
              </Field>
              <Field data-invalid={!!formState.errors.priority}>
                <FieldLabel htmlFor="sec-priority">{t("优先级")}</FieldLabel>
                <Input id="sec-priority" inputMode="numeric" {...register("priority")} aria-invalid={!!formState.errors.priority} />
                <FieldDescription>{t("数字越小越优先，按优先级取第一条命中的规则。")}</FieldDescription>
                <FieldError errors={[formState.errors.priority]} />
              </Field>
            </FieldGroup>
          </form>
        )}
        <SheetFooter className="flex-row justify-end border-t">
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            {t("取消")}
          </Button>
          <Button type="submit" form="security-form" disabled={save.isPending || loading}>
            {save.isPending && <Spinner />}
            {t("保存")}
          </Button>
        </SheetFooter>
      </SheetContent>
    </Sheet>
  )
}

export function AccessSecurityPage() {
  const queryClient = useQueryClient()
  const { can } = useAuth()
  const [keyword, setKeyword] = useState("")
  const ip = useDebouncedValue(keyword, 300)
  const [formOpen, setFormOpen] = useState(false)
  const [editingId, setEditingId] = useState<string | null>(null)
  const [pendingDelete, setPendingDelete] = useState<Rule | null>(null)

  const grid = useServerGrid<Rule>({
    key: ["securities", ip],
    fetch: (p, signal) => ruleApi.paging({ ...p, ip }, signal),
    sortFields: { ip: "ip", rule: "rule", priority: "priority" },
  })
  const remove = useMutation({
    mutationFn: (r: Rule) => ruleApi.remove(r.id),
    onSuccess: () => {
      toast.success(t("规则已删除"))
      setPendingDelete(null)
      void queryClient.invalidateQueries({ queryKey: ["securities"] })
    },
    onError: (e) => toast.error(e instanceof Error ? e.message : t("删除失败")),
  })

  const columns = useMemo<ColumnDef<DataGridFeatures, Rule>[]>(
    () => [
      {
        accessorKey: "ip",
        id: "ip",
        header: ({ column }) => <DataGridColumnHeader column={column} title={t("IP 地址")} />,
        cell: ({ row }) => <span className="font-mono text-xs">{row.original.ip}</span>,
        size: 260,
      },
      {
        accessorKey: "rule",
        id: "rule",
        header: ({ column }) => <DataGridColumnHeader column={column} title={t("规则")} />,
        cell: ({ row }) =>
          row.original.rule === "allow" ? (
            <Badge variant="success-light" size="sm">
              {t("允许")}
            </Badge>
          ) : (
            <Badge variant="destructive-light" size="sm">
              {t("拒绝")}
            </Badge>
          ),
        size: 90,
      },
      {
        accessorKey: "priority",
        id: "priority",
        header: ({ column }) => <DataGridColumnHeader column={column} title={t("优先级")} />,
        cell: ({ row }) => <span className="tabular-nums">{row.original.priority}</span>,
        size: 90,
      },
      {
        accessorKey: "source",
        id: "source",
        header: t("来源"),
        cell: ({ row }) => <span className="text-muted-foreground text-xs">{row.original.source ? translateMessage(row.original.source) : "—"}</span>,
        enableSorting: false,
        size: 140,
      },
      {
        id: "actions",
        header: () => <span className="sr-only">{t("操作")}</span>,
        cell: ({ row }) => (
          <div className="flex justify-end">
            <DropdownMenu>
              <DropdownMenuTrigger asChild>
                <Button size="icon-sm" variant="ghost" aria-label={t("{name} 的更多操作", { name: row.original.ip })}>
                  <MoreHorizontalIcon aria-hidden="true" />
                </Button>
              </DropdownMenuTrigger>
              <DropdownMenuContent align="end">
                {can("access-security-edit") && (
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
                {can("access-security-del") && (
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
  const table = useTable({ features: dataGridFeatures, columns, data: grid.rows, getRowId: (r: Rule) => r.id, ...grid.tableOptions })

  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        title={t("访问安全")}
        description={t("按来源 IP 允许或拒绝访问整个系统")}
        actions={
          can("access-security-add") && (
            <Button
              onClick={() => {
                setEditingId(null)
                setFormOpen(true)
              }}
            >
              <PlusIcon aria-hidden="true" />
              {t("新建规则")}
            </Button>
          )
        }
      />
      <Alert variant="warning">
        <AlertTriangleIcon aria-hidden="true" />
        <AlertDescription>
          {t("规则对管理员同样生效。添加拒绝规则前请确认不会挡住自己当前的 IP；如被锁在外面，需要在服务器上直接修改数据库。")}
        </AlertDescription>
      </Alert>
      <GridPanel
        table={table}
        total={grid.total}
        isLoading={grid.isLoading}
        error={grid.query.error}
        onRetry={() => void grid.query.refetch()}
        emptyMessage={ip ? t("没有符合条件的规则") : t("还没有访问规则，当前允许所有地址访问")}
        toolbar={
          <SearchInput
            value={keyword}
            onChange={(v) => {
              setKeyword(v)
              grid.resetPage()
            }}
            placeholder={t("搜索 IP")}
          />
        }
      />
      <RuleFormSheet open={formOpen} onOpenChange={setFormOpen} id={editingId} />
      <ConfirmDialog
        open={pendingDelete !== null}
        onOpenChange={(o) => !o && setPendingDelete(null)}
        title={t("删除访问规则")}
        description={t("确定删除「{ip}」这条规则？", { ip: pendingDelete?.ip ?? "" })}
        confirmText={t("删除")}
        pending={remove.isPending}
        onConfirm={() => pendingDelete && remove.mutate(pendingDelete)}
      />
    </div>
  )
}
