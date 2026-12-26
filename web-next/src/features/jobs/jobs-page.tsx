// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { useEffect, useMemo, useState } from "react"
import { Controller, useForm, useWatch } from "react-hook-form"
import { zodResolver } from "@hookform/resolvers/zod"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { type ColumnDef, useTable } from "@tanstack/react-table"
import { FileTextIcon, MoreHorizontalIcon, PencilIcon, PlayIcon, PlusIcon, Trash2Icon } from "lucide-react"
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
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Sheet, SheetContent, SheetDescription, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet"
import { Skeleton } from "@/components/ui/skeleton"
import { Spinner } from "@/components/ui/spinner"
import { Switch } from "@/components/ui/switch"
import { Textarea } from "@/components/ui/textarea"
import { useAuth } from "@/features/auth/auth-context"
import { type Feature, useLicense } from "@/features/settings/use-license"
import { api, type Page } from "@/lib/api"
import { t } from "@/lib/i18n"
import { ee } from "@/ee-registry"
import { useDebouncedValue } from "@/lib/use-debounced-value"
import { useServerGrid } from "@/lib/use-server-grid"

type Job = {
  id: string
  name: string
  func: string
  cron: string
  mode: "all" | "custom" | string
  resourceIds: string
  status: "running" | "not-running" | string
  metadata: string
  created: string
  updated: string
}
type JobLog = { id: string; timestamp: string; message: string }

const FUNC_LABEL: Record<string, string> = {
  "shell-job": t("Shell 脚本"),
  "check-asset-status-job": t("资产状态检测"),
  ...Object.fromEntries((ee.jobTypes ?? []).map((j) => [j.func, j.label])),
}
const eeJobType = (func: string) => ee.jobTypes?.find((j) => j.func === func)
// 需要专业版授权的任务类型
function funcLocked(func: string, missing: (f: Feature) => boolean) {
  const feature = eeJobType(func)?.feature
  return feature !== undefined && missing(feature)
}
// 从未更新过的任务后端返回零值时间
const blankTime = (v: string) => (v && !v.startsWith("0001") ? v : "")

const jobApi = {
  paging: (q: Record<string, string | number | undefined>, signal?: AbortSignal) => api.get<Page<Job>>("/jobs/paging", q, signal),
  get: (id: string) => api.get<Job>(`/jobs/${id}`),
  create: (v: unknown) => api.post<string>("/jobs", v),
  update: (id: string, v: unknown) => api.put<null>(`/jobs/${id}`, v),
  remove: (id: string) => api.del<null>(`/jobs/${encodeURIComponent(id)}`),
  setStatus: (id: string, status: string) => api.post<null>(`/jobs/${id}/change-status?status=${status}`),
  exec: (id: string) => api.post<string>(`/jobs/${id}/exec`),
  logs: (id: string, q: Record<string, number>, signal?: AbortSignal) => api.get<Page<JobLog>>(`/jobs/${id}/logs/paging`, q, signal),
  clearLogs: (id: string) => api.del<null>(`/jobs/${id}/logs`),
}

const schema = z
  .object({
    func: z.string(),
    name: z.string().trim().min(1, t("请输入任务名称")).max(200),
    // robfig/cron 带秒字段：秒 分 时 日 月 周
    cron: z
      .string()
      .trim()
      .refine((v) => v.split(/\s+/).length === 6 || v.startsWith("@"), t("需要 6 段（秒 分 时 日 月 周），或 @every 1h 这类写法")),
    shell: z.string(),
    mode: z.enum(["all", "custom"]),
    resourceIds: z.array(z.string()),
    // 企业版任务类型的选项，见 EeJobType.option
    option: z.string(),
  })
  .refine((v) => v.func !== "shell-job" || v.shell.trim() !== "", { path: ["shell"], message: t("请输入要执行的脚本") })
  .superRefine((v, ctx) => {
    const type = eeJobType(v.func)
    if (type?.option?.required && !v.option) ctx.addIssue({ code: "custom", path: ["option"], message: type.option.required })
  })
  .refine((v) => v.mode !== "custom" || v.resourceIds.length > 0, { path: ["resourceIds"], message: t("请选择资产") })
type FormValues = z.infer<typeof schema>
const EMPTY: FormValues = { func: "shell-job", name: "", cron: "0 0 2 * * *", shell: "", mode: "all", resourceIds: [], option: "" }

function JobFormSheet({ open, onOpenChange, id }: { open: boolean; onOpenChange: (o: boolean) => void; id: string | null }) {
  const queryClient = useQueryClient()
  const license = useLicense()
  const editing = Boolean(id)
  const detail = useQuery({ queryKey: ["job", id], queryFn: () => jobApi.get(id as string), enabled: open && editing })
  const { register, control, handleSubmit, reset, setValue, formState } = useForm<FormValues>({ resolver: zodResolver(schema), defaultValues: EMPTY })
  const func = useWatch({ control, name: "func" })
  const mode = useWatch({ control, name: "mode" })
  const eeType = eeJobType(func)
  const eeOption = eeType?.option
  // 与旧版一致：Shell 脚本只能选 SSH 资产，状态检测可选全部资产；企业版的任务只处理 SSH 资产
  const sshOnly = func === "shell-job" || Boolean(eeType)
  const assets = useQuery({
    queryKey: ["assets", "all", sshOnly ? "ssh" : ""],
    queryFn: () => api.get<{ id: string; name: string }[]>("/assets", sshOnly ? { protocol: "ssh" } : {}),
    enabled: open,
  })
  useEffect(() => {
    if (!open) return
    if (!editing) reset(EMPTY)
    else if (detail.data) {
      const d = detail.data
      let shell = ""
      let option = ""
      try {
        const meta = JSON.parse(d.metadata || "{}") as Record<string, string | undefined>
        shell = meta.shell ?? ""
        option = meta[eeJobType(d.func)?.option?.key ?? ""] ?? ""
      } catch {
        /* 历史数据格式异常时留空 */
      }
      reset({
        func: d.func,
        name: d.name,
        cron: d.cron,
        shell,
        mode: d.mode === "custom" ? "custom" : "all",
        resourceIds: d.resourceIds ? d.resourceIds.split(",").filter(Boolean) : [],
        option,
      })
    }
  }, [open, editing, detail.data, reset])

  const save = useMutation({
    mutationFn: (v: FormValues) => {
      const option = eeJobType(v.func)?.option
      const body = {
        name: v.name,
        func: v.func,
        cron: v.cron,
        mode: v.mode,
        resourceIds: v.mode === "custom" ? v.resourceIds.join(",") : "",
        metadata: v.func === "shell-job" ? JSON.stringify({ shell: v.shell }) : option && v.option ? JSON.stringify({ [option.key]: v.option }) : "",
      }
      return editing ? jobApi.update(id as string, body) : jobApi.create(body)
    },
    onSuccess: () => {
      toast.success(editing ? t("任务已更新") : t("任务已创建"))
      void queryClient.invalidateQueries({ queryKey: ["jobs"] })
      void queryClient.invalidateQueries({ queryKey: ["job", id] })
      onOpenChange(false)
    },
    onError: (e) => toast.error(e instanceof Error ? e.message : t("保存失败")),
  })
  const loading = editing && detail.isLoading

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent className="w-full gap-0 sm:max-w-lg">
        <SheetHeader>
          <SheetTitle>{editing ? t("编辑计划任务") : t("新建计划任务")}</SheetTitle>
          <SheetDescription>{t("按 cron 表达式定时执行，执行结果记录在任务日志中。")}</SheetDescription>
        </SheetHeader>
        {loading ? (
          <div className="flex flex-col gap-4 p-4">
            {Array.from({ length: 4 }, (_, i) => (
              <Skeleton key={i} className="h-9 w-full" />
            ))}
          </div>
        ) : (
          <form id="job-form" className="min-h-0 flex-1 overflow-y-auto px-4 pb-4" onSubmit={handleSubmit((v) => save.mutate(v))}>
            <FieldGroup className="gap-4">
              <Field>
                <FieldLabel htmlFor="job-func">{t("任务类型")}</FieldLabel>
                <Controller
                  control={control}
                  name="func"
                  render={({ field }) => (
                    <Select
                      value={field.value}
                      onValueChange={(v) => {
                        field.onChange(v)
                        // 选项的含义随类型不同（剧本、账号模板），不能带到新类型
                        setValue("option", "")
                      }}
                    >
                      <SelectTrigger id="job-func" className="w-full">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="shell-job">{t("Shell 脚本")}</SelectItem>
                        <SelectItem value="check-asset-status-job">{t("资产状态检测")}</SelectItem>
                        {(ee.jobTypes ?? []).map((j) => (
                          <SelectItem key={j.func} value={j.func} disabled={license.missing(j.feature)}>
                            {license.missing(j.feature) ? j.lockedLabel : j.label}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  )}
                />
              </Field>
              <Field data-invalid={!!formState.errors.name}>
                <FieldLabel htmlFor="job-name">{t("名称")}</FieldLabel>
                <Input id="job-name" {...register("name")} aria-invalid={!!formState.errors.name} />
                <FieldError errors={[formState.errors.name]} />
              </Field>
              {func === "shell-job" && (
                <Field data-invalid={!!formState.errors.shell}>
                  <FieldLabel htmlFor="job-shell">{t("Shell 脚本")}</FieldLabel>
                  <Textarea
                    id="job-shell"
                    rows={8}
                    spellCheck={false}
                    className="font-mono text-xs"
                    {...register("shell")}
                    aria-invalid={!!formState.errors.shell}
                  />
                  <FieldError errors={[formState.errors.shell]} />
                </Field>
              )}
              {eeOption && (
                <Field data-invalid={!!formState.errors.option}>
                  <FieldLabel htmlFor="job-option">{eeOption.label}</FieldLabel>
                  <Controller
                    control={control}
                    name="option"
                    render={({ field }) => <eeOption.Input id="job-option" value={field.value} onChange={field.onChange} invalid={!!formState.errors.option} />}
                  />
                  <FieldError errors={[formState.errors.option]} />
                </Field>
              )}
              <Field data-invalid={!!formState.errors.cron}>
                <FieldLabel htmlFor="job-cron">{t("cron 表达式")}</FieldLabel>
                <Input id="job-cron" className="font-mono" {...register("cron")} aria-invalid={!!formState.errors.cron} />
                <FieldDescription>{t("秒 分 时 日 月 周，例如每天 02:00 为 0 0 2 * * *")}</FieldDescription>
                <FieldError errors={[formState.errors.cron]} />
              </Field>
              <Field>
                <FieldLabel>{t("目标资产")}</FieldLabel>
                <Controller
                  control={control}
                  name="mode"
                  render={({ field }) => (
                    <RadioGroup value={field.value} onValueChange={field.onChange} className="flex gap-4">
                      {[
                        { v: "all", l: t("全部资产") },
                        { v: "custom", l: t("指定资产") },
                      ].map((o) => (
                        <Field key={o.v} orientation="horizontal" className="w-auto gap-2">
                          <RadioGroupItem value={o.v} id={`job-mode-${o.v}`} />
                          <FieldLabel htmlFor={`job-mode-${o.v}`} className="font-normal">
                            {o.l}
                          </FieldLabel>
                        </Field>
                      ))}
                    </RadioGroup>
                  )}
                />
              </Field>
              {mode === "custom" && (
                <Field data-invalid={!!formState.errors.resourceIds}>
                  <FieldLabel htmlFor="job-assets">{t("选择资产")}</FieldLabel>
                  <Controller
                    control={control}
                    name="resourceIds"
                    render={({ field }) => (
                      <MultiSelect
                        id="job-assets"
                        options={(assets.data ?? []).map((a) => ({ value: a.id, label: a.name }))}
                        value={field.value}
                        onChange={field.onChange}
                        loading={assets.isLoading}
                        placeholder={t("选择资产")}
                        aria-invalid={!!formState.errors.resourceIds}
                      />
                    )}
                  />
                  <FieldError errors={[formState.errors.resourceIds]} />
                </Field>
              )}
            </FieldGroup>
          </form>
        )}
        <SheetFooter className="flex-row justify-end border-t">
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            {t("取消")}
          </Button>
          <Button type="submit" form="job-form" disabled={save.isPending || loading}>
            {save.isPending && <Spinner />}
            {t("保存")}
          </Button>
        </SheetFooter>
      </SheetContent>
    </Sheet>
  )
}

function JobLogsSheet({ job, onOpenChange }: { job: Job; onOpenChange: (o: boolean) => void }) {
  const queryClient = useQueryClient()
  const { can } = useAuth()
  const [confirmClear, setConfirmClear] = useState(false)
  const grid = useServerGrid<JobLog>({
    key: ["job-logs", job.id],
    fetch: (p, signal) => jobApi.logs(job.id, { pageIndex: p.pageIndex, pageSize: p.pageSize }, signal),
  })
  const clear = useMutation({
    mutationFn: () => jobApi.clearLogs(job.id),
    onSuccess: () => {
      toast.success(t("日志已清空"))
      setConfirmClear(false)
      void queryClient.invalidateQueries({ queryKey: ["job-logs", job.id] })
    },
    onError: (e) => toast.error(e instanceof Error ? e.message : t("清空失败")),
  })
  const columns = useMemo<ColumnDef<DataGridFeatures, JobLog>[]>(
    () => [
      {
        accessorKey: "timestamp",
        id: "timestamp",
        header: t("时间"),
        cell: ({ row }) => <span className="text-muted-foreground text-xs tabular-nums">{row.original.timestamp}</span>,
        enableSorting: false,
        size: 160,
      },
      {
        accessorKey: "message",
        id: "message",
        header: t("结果"),
        cell: ({ row }) => <pre className="font-mono text-xs whitespace-pre-wrap break-all">{row.original.message}</pre>,
        enableSorting: false,
        size: 480,
      },
    ],
    []
  )
  const table = useTable({ features: dataGridFeatures, columns, data: grid.rows, getRowId: (r: JobLog) => r.id, ...grid.tableOptions })

  return (
    <Sheet open onOpenChange={onOpenChange}>
      <SheetContent className="w-full gap-0 sm:max-w-3xl">
        <SheetHeader>
          <SheetTitle>{t("「{name}」执行日志", { name: job.name })}</SheetTitle>
          <SheetDescription>{t("保留条数在系统设置中配置。")}</SheetDescription>
        </SheetHeader>
        <div className="min-h-0 flex-1 overflow-y-auto px-4 pb-4">
          <GridPanel
            table={table}
            total={grid.total}
            isLoading={grid.isLoading}
            error={grid.query.error}
            onRetry={() => void grid.query.refetch()}
            emptyMessage={t("还没有执行记录")}
            toolbar={
              can("job-log-clear") && grid.total > 0 ? (
                <Button variant="outline" size="sm" className="sm:ml-auto" onClick={() => setConfirmClear(true)}>
                  <Trash2Icon aria-hidden="true" />
                  {t("清空日志")}
                </Button>
              ) : undefined
            }
          />
        </div>
        <ConfirmDialog
          open={confirmClear}
          onOpenChange={setConfirmClear}
          title={t("清空日志")}
          description={t("确定清空该任务的全部执行日志？")}
          confirmText={t("清空")}
          pending={clear.isPending}
          onConfirm={() => clear.mutate()}
        />
      </SheetContent>
    </Sheet>
  )
}

export function JobsPage() {
  const queryClient = useQueryClient()
  const { can } = useAuth()
  const { missing } = useLicense()
  const [keyword, setKeyword] = useState("")
  const name = useDebouncedValue(keyword, 300)
  const [formOpen, setFormOpen] = useState(false)
  const [editingId, setEditingId] = useState<string | null>(null)
  const [logsOf, setLogsOf] = useState<Job | null>(null)
  const [pendingDelete, setPendingDelete] = useState<Job | null>(null)
  const [pendingRun, setPendingRun] = useState<Job | null>(null)

  const grid = useServerGrid<Job>({
    key: ["jobs", name],
    fetch: (p, signal) => jobApi.paging({ ...p, name }, signal),
    sortFields: { name: "name", created: "created", updated: "updated" },
  })
  const refresh = () => void queryClient.invalidateQueries({ queryKey: ["jobs"] })

  const setStatus = useMutation({
    mutationFn: (v: { id: string; on: boolean }) => jobApi.setStatus(v.id, v.on ? "running" : "not-running"),
    onSuccess: (_, v) => {
      toast.success(v.on ? t("任务已开启") : t("任务已关闭"))
      refresh()
    },
    onError: (e) => toast.error(e instanceof Error ? e.message : t("操作失败")),
  })
  const exec = useMutation({
    mutationFn: (j: Job) => jobApi.exec(j.id),
    onSuccess: () => {
      toast.success(t("已开始执行，结果见执行日志"))
      setPendingRun(null)
    },
    onError: (e) => toast.error(e instanceof Error ? e.message : t("执行失败")),
  })
  const remove = useMutation({
    mutationFn: (j: Job) => jobApi.remove(j.id),
    onSuccess: () => {
      toast.success(t("任务已删除"))
      setPendingDelete(null)
      refresh()
    },
    onError: (e) => toast.error(e instanceof Error ? e.message : t("删除失败")),
  })

  const columns = useMemo<ColumnDef<DataGridFeatures, Job>[]>(
    () => [
      {
        accessorKey: "name",
        id: "name",
        header: ({ column }) => <DataGridColumnHeader column={column} title={t("名称")} />,
        cell: ({ row }) => <span className="font-medium">{t(row.original.name)}</span>,
        size: 200,
      },
      {
        accessorKey: "func",
        id: "func",
        header: t("类型"),
        cell: ({ row }) => (
          <Badge variant="secondary" size="sm">
            {FUNC_LABEL[row.original.func] ?? row.original.func}
          </Badge>
        ),
        enableSorting: false,
        size: 120,
      },
      {
        accessorKey: "cron",
        id: "cron",
        header: "cron",
        cell: ({ row }) => <span className="font-mono text-xs">{row.original.cron}</span>,
        enableSorting: false,
        size: 140,
      },
      {
        accessorKey: "mode",
        id: "mode",
        header: t("资产"),
        cell: ({ row }) =>
          row.original.mode === "custom" ? (
            <span className="text-xs">{t("{count} 台", { count: row.original.resourceIds.split(",").filter(Boolean).length })}</span>
          ) : (
            <span className="text-muted-foreground text-xs">{t("全部")}</span>
          ),
        enableSorting: false,
        size: 80,
      },
      {
        accessorKey: "status",
        id: "status",
        header: t("开启"),
        cell: ({ row }) => (
          <Switch
            size="sm"
            checked={row.original.status === "running"}
            disabled={!can("job-change-status") || setStatus.isPending || (funcLocked(row.original.func, missing) && row.original.status !== "running")}
            aria-label={t("{name} 开启状态", { name: row.original.name })}
            onCheckedChange={(on) => setStatus.mutate({ id: row.original.id, on })}
          />
        ),
        enableSorting: false,
        size: 70,
      },
      {
        accessorKey: "updated",
        id: "updated",
        header: ({ column }) => <DataGridColumnHeader column={column} title={t("更新时间")} />,
        cell: ({ row }) => <span className="text-muted-foreground text-xs tabular-nums">{blankTime(row.original.updated) || blankTime(row.original.created) || "—"}</span>,
        size: 160,
      },
      {
        id: "actions",
        header: () => <span className="sr-only">{t("操作")}</span>,
        cell: ({ row }) => {
          const j = row.original
          return (
            <div className="flex justify-end">
              <DropdownMenu>
                <DropdownMenuTrigger asChild>
                  <Button size="icon-sm" variant="ghost" aria-label={t("{name} 的更多操作", { name: j.name })}>
                    <MoreHorizontalIcon aria-hidden="true" />
                  </Button>
                </DropdownMenuTrigger>
                <DropdownMenuContent align="end">
                  {can("job-run") && (
                    <DropdownMenuItem disabled={funcLocked(j.func, missing)} onSelect={() => setPendingRun(j)}>
                      <PlayIcon aria-hidden="true" />
                      {t("立即执行")}
                    </DropdownMenuItem>
                  )}
                  {can("job-log") && (
                    <DropdownMenuItem onSelect={() => setLogsOf(j)}>
                      <FileTextIcon aria-hidden="true" />
                      {t("执行日志")}
                    </DropdownMenuItem>
                  )}
                  {can("job-edit") && (
                    <DropdownMenuItem
                      disabled={funcLocked(j.func, missing)}
                      onSelect={() => {
                        setEditingId(j.id)
                        setFormOpen(true)
                      }}
                    >
                      <PencilIcon aria-hidden="true" />
                      {t("编辑")}
                    </DropdownMenuItem>
                  )}
                  {can("job-del") && (
                    <>
                      <DropdownMenuSeparator />
                      <DropdownMenuItem variant="destructive" onSelect={() => setPendingDelete(j)}>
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
    [can, setStatus, missing]
  )
  const table = useTable({ features: dataGridFeatures, columns, data: grid.rows, getRowId: (r: Job) => r.id, ...grid.tableOptions })

  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        title={t("计划任务")}
        description={t("定时执行 Shell 脚本或检测资产在线状态")}
        actions={
          can("job-add") && (
            <Button
              onClick={() => {
                setEditingId(null)
                setFormOpen(true)
              }}
            >
              <PlusIcon aria-hidden="true" />
              {t("新建任务")}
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
        emptyMessage={name ? t("没有符合条件的任务") : t("还没有计划任务")}
        toolbar={
          <SearchInput
            value={keyword}
            onChange={(v) => {
              setKeyword(v)
              grid.resetPage()
            }}
            placeholder={t("搜索任务名称")}
          />
        }
      />
      <JobFormSheet open={formOpen} onOpenChange={setFormOpen} id={editingId} />
      {logsOf && <JobLogsSheet job={logsOf} onOpenChange={(o) => !o && setLogsOf(null)} />}
      <ConfirmDialog
        open={pendingDelete !== null}
        onOpenChange={(o) => !o && setPendingDelete(null)}
        title={t("删除计划任务")}
        description={t("确定删除「{name}」？", { name: pendingDelete?.name ?? "" })}
        confirmText={t("删除")}
        pending={remove.isPending}
        onConfirm={() => pendingDelete && remove.mutate(pendingDelete)}
      />
      {/* Shell 任务可能对全部 SSH 资产执行命令，误点代价大 */}
      <ConfirmDialog
        open={pendingRun !== null}
        onOpenChange={(o) => !o && setPendingRun(null)}
        title={t("立即执行计划任务")}
        description={t("确定立即执行「{name}」？任务会按配置对目标资产执行。", { name: pendingRun?.name ?? "" })}
        confirmText={t("执行")}
        destructive={false}
        pending={exec.isPending}
        onConfirm={() => pendingRun && exec.mutate(pendingRun)}
      />
    </div>
  )
}
