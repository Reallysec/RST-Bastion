// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { useMemo, useState } from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { type ColumnDef, useTable } from "@tanstack/react-table"
import { Trash2Icon } from "lucide-react"
import { toast } from "sonner"

import { GridPanel } from "@/components/grid-panel"
import { MultiSelect, type Option } from "@/components/multi-select"
import { Badge } from "@/components/reui/badge"
import { dataGridFeatures, type DataGridFeatures } from "@/components/reui/data-grid/data-grid"
import { Button } from "@/components/ui/button"
import { Field, FieldDescription, FieldError, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet"
import { Spinner } from "@/components/ui/spinner"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { api, type Page } from "@/lib/api"
import { t } from "@/lib/i18n"
import { useServerGrid } from "@/lib/use-server-grid"
import { commandFilterApi, strategyApi, userApi, userGroupApi } from "@/features/identity/identity-api"
import { nodeApi } from "@/features/assets/asset-api"

export type AuthorisedSubject =
  | { kind: "user"; id: string; name: string }
  | { kind: "userGroup"; id: string; name: string }
  | { kind: "asset"; id: string; name: string }

type Row = { id: string; target: string; strategyName: string; commandFilterName: string; created: string; validFrom: number; validTo: number; accounts: string }
type RawRow = Record<string, string> & { validFrom?: number; validTo?: number; accounts?: string }

/** 授权有效期（Unix 毫秒，0 表示不限）与限定账号（逗号分隔的登录用户名，空表示全部账号） */
type Validity = { validFrom: number; validTo: number; accounts: string }

/** 授权的一个维度：列出已授权对象、添加、移除 */
type Dimension = {
  key: string
  /** 被授权对象的称呼，如“资产” */
  noun: string
  /** 界面文案（含被授权对象称呼的整句，便于英文语序） */
  text: { add: string; pick: string; none: string; empty: string; granted: (count: number) => string }
  listPath: string
  listQuery: Record<string, string>
  nameField: string
  /** 已授权对象 ID（用于从候选里排除） */
  selectedQuery: Record<string, string>
  loadOptions: () => Promise<Option[]>
  grant: (ids: string[], strategyId: string, commandFilterId: string, validity: Validity) => Promise<unknown>
}

const NO_STRATEGY = "__none__"

function dimensionsOf(s: AuthorisedSubject): Dimension[] {
  const assets = (filter: Record<string, string>): Dimension => ({
    key: "assets",
    noun: t("资产"),
    text: {
      add: t("添加资产"),
      pick: t("选择要授权的资产"),
      none: t("没有可授权的资产"),
      empty: t("还没有授权任何资产"),
      granted: (count) => t("已授权 {count} 个资产", { count }),
    },
    listPath: "/authorised/assets/paging",
    listQuery: filter,
    nameField: "assetName",
    selectedQuery: { ...filter, key: "assetId" },
    loadOptions: () => api.get<{ id: string; name: string }[]>("/assets").then((l) => l.map((a) => ({ value: a.id, label: a.name }))),
    grant: (ids, strategyId, commandFilterId, validity) =>
      api.post("/authorised/assets", { assetIds: ids, strategyId, commandFilterId, ...validity, ...filter }),
  })
  // 按节点授权：节点及其子节点下的全部资产（包括之后加入的）
  const nodes = (filter: Record<string, string>): Dimension => ({
    key: "nodes",
    noun: t("节点"),
    text: {
      add: t("添加节点"),
      pick: t("选择要授权的节点"),
      none: t("没有可授权的节点"),
      empty: t("还没有授权任何节点"),
      granted: (count) => t("已授权 {count} 个节点", { count }),
    },
    listPath: "/authorised/nodes/paging",
    listQuery: filter,
    nameField: "nodeName",
    selectedQuery: { ...filter, key: "nodeId" },
    loadOptions: () => nodeApi.tree().then((l) => l.map((n) => ({ value: n.id, label: n.path }))),
    grant: (ids, strategyId, commandFilterId, validity) =>
      api.post("/authorised/nodes", { nodeIds: ids, strategyId, commandFilterId, ...validity, ...filter }),
  })
  if (s.kind === "user") return [assets({ userId: s.id }), nodes({ userId: s.id })]
  if (s.kind === "userGroup") return [assets({ userGroupId: s.id }), nodes({ userGroupId: s.id })]
  return [
    {
      key: "users",
      noun: t("用户"),
      text: {
        add: t("添加用户"),
        pick: t("选择要授权的用户"),
        none: t("没有可授权的用户"),
        empty: t("还没有授权任何用户"),
        granted: (count) => t("已授权 {count} 个用户", { count }),
      },
      listPath: "/authorised/users/paging",
      listQuery: { assetId: s.id },
      nameField: "userName",
      selectedQuery: { assetId: s.id, key: "userId" },
      loadOptions: () => userApi.all().then((l) => l.map((u) => ({ value: u.id, label: u.nickname }))),
      grant: (ids, strategyId, commandFilterId, validity) =>
        api.post("/authorised/users", { userIds: ids, strategyId, commandFilterId, ...validity, assetId: s.id }),
    },
    {
      key: "user-groups",
      noun: t("用户组@@one"),
      text: {
        add: t("添加用户组"),
        pick: t("选择要授权的用户组"),
        none: t("没有可授权的用户组"),
        empty: t("还没有授权任何用户组"),
        granted: (count) => t("已授权 {count} 个用户组", { count }),
      },
      listPath: "/authorised/user-groups/paging",
      listQuery: { assetId: s.id },
      nameField: "userGroupName",
      selectedQuery: { assetId: s.id, key: "userGroupId" },
      loadOptions: () => userGroupApi.all().then((l) => l.map((g) => ({ value: g.id, label: g.name }))),
      grant: (ids, strategyId, commandFilterId, validity) =>
        api.post("/authorised/user-groups", { userGroupIds: ids, strategyId, commandFilterId, ...validity, assetId: s.id }),
    },
  ]
}

function toMillis(local: string) {
  if (!local) return 0
  const t = new Date(local).getTime()
  return Number.isNaN(t) ? 0 : t
}

function formatTime(ms: number) {
  const d = new Date(ms)
  const p = (n: number) => String(n).padStart(2, "0")
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`
}

function ValidityCell({ from, to }: { from: number; to: number }) {
  const [now] = useState(() => Date.now())
  if (!from && !to) return <span className="text-muted-foreground text-xs">{t("长期有效")}</span>
  const state = to && now >= to ? "expired" : from && now < from ? "pending" : "active"
  return (
    <div className="flex flex-col gap-0.5 text-xs tabular-nums">
      <span>
        {t("{from} 至 {to}", { from: from ? formatTime(from) : t("立即"), to: to ? formatTime(to) : t("长期") })}
      </span>
      {state === "expired" && (
        <Badge variant="destructive-light" size="sm" className="w-fit">
          {t("已过期")}
        </Badge>
      )}
      {state === "pending" && (
        <Badge variant="secondary" size="sm" className="w-fit">
          {t("未生效")}
        </Badge>
      )}
    </div>
  )
}

function DimensionPanel({ dim, open }: { dim: Dimension; open: boolean }) {
  const queryClient = useQueryClient()
  const [picked, setPicked] = useState<string[]>([])
  const [strategyId, setStrategyId] = useState(NO_STRATEGY)
  const [commandFilterId, setCommandFilterId] = useState(NO_STRATEGY)
  // datetime-local 输入值（本地时间），留空表示不限
  const [validFrom, setValidFrom] = useState("")
  const [validTo, setValidTo] = useState("")
  const [accounts, setAccounts] = useState("")
  const validity: Validity = { validFrom: toMillis(validFrom), validTo: toMillis(validTo), accounts }
  const windowError = validity.validTo && validity.validTo <= validity.validFrom ? t("到期时间必须晚于生效时间") : ""
  const baseKey = ["authorised", dim.listPath, dim.listQuery]

  const grid = useServerGrid<Row>({
    key: [...baseKey, "list"],
    fetch: (p, signal) =>
      api.get<Page<RawRow>>(dim.listPath, { ...dim.listQuery, pageIndex: p.pageIndex, pageSize: p.pageSize }, signal).then((r) => ({
        total: r.total,
        items: r.items.map((it) => ({
          id: it.id,
          target: it[dim.nameField],
          strategyName: it.strategyName,
          commandFilterName: it.commandFilterName,
          created: it.created,
          validFrom: it.validFrom ?? 0,
          validTo: it.validTo ?? 0,
          accounts: it.accounts ?? "",
        })),
      })),
  })
  const selected = useQuery({
    queryKey: [...baseKey, "selected"],
    queryFn: () => api.get<string[]>("/authorised/selected", dim.selectedQuery),
    enabled: open,
  })
  const options = useQuery({ queryKey: ["authorised-options", dim.key], queryFn: dim.loadOptions, enabled: open })
  const strategies = useQuery({ queryKey: ["strategies", "all"], queryFn: strategyApi.all, enabled: open })
  const commandFilters = useQuery({ queryKey: ["command-filters", "all"], queryFn: commandFilterApi.all, enabled: open })

  const available = useMemo(() => {
    const taken = new Set(selected.data ?? [])
    return (options.data ?? []).filter((o) => !taken.has(o.value))
  }, [options.data, selected.data])

  const refresh = () => void queryClient.invalidateQueries({ queryKey: baseKey })

  const grant = useMutation({
    mutationFn: () => dim.grant(picked, strategyId === NO_STRATEGY ? "" : strategyId, commandFilterId === NO_STRATEGY ? "" : commandFilterId, validity),
    onSuccess: () => {
      toast.success(dim.text.granted(picked.length))
      setPicked([])
      setValidFrom("")
      setValidTo("")
      setAccounts("")
      refresh()
    },
    onError: (e) => toast.error(e instanceof Error ? e.message : t("授权失败")),
  })
  const revoke = useMutation({
    mutationFn: (id: string) => api.del(`/authorised/${encodeURIComponent(id)}`),
    onSuccess: () => {
      toast.success(t("已移除授权"))
      refresh()
    },
    onError: (e) => toast.error(e instanceof Error ? e.message : t("移除失败")),
  })

  const columns = useMemo<ColumnDef<DataGridFeatures, Row>[]>(
    () => [
      { accessorKey: "target", id: "target", header: dim.noun, enableSorting: false, size: 200 },
      {
        accessorKey: "strategyName",
        id: "strategyName",
        header: t("授权策略@@one"),
        cell: ({ row }) =>
          row.original.strategyName ? (
            <Badge variant="info-light" size="sm">
              {row.original.strategyName}
            </Badge>
          ) : (
            <span className="text-muted-foreground text-xs">{t("不限制")}</span>
          ),
        enableSorting: false,
        size: 140,
      },
      {
        accessorKey: "commandFilterName",
        id: "commandFilterName",
        header: t("命令过滤@@one"),
        cell: ({ row }) =>
          row.original.commandFilterName ? (
            <Badge variant="warning-light" size="sm">
              {row.original.commandFilterName}
            </Badge>
          ) : (
            <span className="text-muted-foreground text-xs">{t("不过滤")}</span>
          ),
        enableSorting: false,
        size: 120,
      },
      {
        accessorKey: "accounts",
        id: "accounts",
        header: t("可用账号"),
        cell: ({ row }) =>
          row.original.accounts ? (
            <span className="font-mono text-xs">{row.original.accounts.split(",").join(t("、"))}</span>
          ) : (
            <span className="text-muted-foreground text-xs">{t("全部账号")}</span>
          ),
        enableSorting: false,
        size: 120,
      },
      {
        id: "validity",
        header: t("有效期"),
        cell: ({ row }) => <ValidityCell from={row.original.validFrom} to={row.original.validTo} />,
        enableSorting: false,
        size: 180,
      },
      {
        accessorKey: "created",
        id: "created",
        header: t("授权时间"),
        cell: ({ row }) => <span className="text-muted-foreground text-xs tabular-nums">{row.original.created}</span>,
        enableSorting: false,
        size: 160,
      },
      {
        id: "actions",
        header: () => <span className="sr-only">{t("操作")}</span>,
        cell: ({ row }) => (
          <div className="flex justify-end">
            <Button
              size="icon-sm"
              variant="ghost"
              aria-label={t("移除 {name} 的授权", { name: row.original.target })}
              disabled={revoke.isPending}
              onClick={() => revoke.mutate(row.original.id)}
            >
              <Trash2Icon aria-hidden="true" />
            </Button>
          </div>
        ),
        enableSorting: false,
        size: 50,
      },
    ],
    [dim.noun, revoke]
  )
  const table = useTable({
    features: dataGridFeatures,
    columns,
    data: grid.rows,
    getRowId: (r: Row) => r.id,
    ...grid.tableOptions,
  })

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-end">
        <Field className="min-w-0 flex-1">
          <FieldLabel htmlFor={`grant-${dim.key}`}>{dim.text.add}</FieldLabel>
          <MultiSelect
            id={`grant-${dim.key}`}
            options={available}
            value={picked}
            onChange={setPicked}
            loading={options.isLoading || selected.isLoading}
            placeholder={dim.text.pick}
            emptyText={dim.text.none}
          />
        </Field>
        <Field className="sm:w-40">
          <FieldLabel htmlFor={`strategy-${dim.key}`}>{t("授权策略@@one")}</FieldLabel>
          <Select value={strategyId} onValueChange={setStrategyId}>
            <SelectTrigger id={`strategy-${dim.key}`} className="w-full">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value={NO_STRATEGY}>{t("不限制")}</SelectItem>
              {(strategies.data ?? []).map((s) => (
                <SelectItem key={s.id} value={s.id}>
                  {s.name}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </Field>
        <Field className="sm:w-40">
          <FieldLabel htmlFor={`command-filter-${dim.key}`}>{t("命令过滤@@one")}</FieldLabel>
          <Select value={commandFilterId} onValueChange={setCommandFilterId}>
            <SelectTrigger id={`command-filter-${dim.key}`} className="w-full">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value={NO_STRATEGY}>{t("不过滤")}</SelectItem>
              {(commandFilters.data ?? []).map((f) => (
                <SelectItem key={f.id} value={f.id}>
                  {f.name}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </Field>
        <Button disabled={picked.length === 0 || grant.isPending || windowError !== ""} onClick={() => grant.mutate()}>
          {grant.isPending && <Spinner />}
          {t("授权")}
        </Button>
      </div>
      <div className="flex flex-col gap-3 sm:flex-row sm:items-start">
        <Field className="sm:w-56">
          <FieldLabel htmlFor={`valid-from-${dim.key}`}>{t("生效时间")}</FieldLabel>
          <Input id={`valid-from-${dim.key}`} type="datetime-local" value={validFrom} onChange={(e) => setValidFrom(e.target.value)} />
        </Field>
        <Field className="sm:w-56" data-invalid={windowError !== "" || undefined}>
          <FieldLabel htmlFor={`valid-to-${dim.key}`}>{t("到期时间")}</FieldLabel>
          <Input
            id={`valid-to-${dim.key}`}
            type="datetime-local"
            value={validTo}
            onChange={(e) => setValidTo(e.target.value)}
            aria-invalid={windowError !== "" || undefined}
          />
          {windowError && <FieldError>{windowError}</FieldError>}
        </Field>
        <FieldDescription className="sm:mt-7">{t("留空表示不限。到期后授权自动失效，正在进行的会话会被断开。")}</FieldDescription>
      </div>
      <Field>
        <FieldLabel htmlFor={`accounts-${dim.key}`}>{t("限定账号")}</FieldLabel>
        <Input
          id={`accounts-${dim.key}`}
          className="sm:w-96"
          placeholder={t("例如 deploy, ops；留空表示资产上的全部账号")}
          value={accounts}
          onChange={(e) => setAccounts(e.target.value)}
        />
        <FieldDescription>{t("按登录用户名限定，多个用逗号分隔。一次授权多个资产时，对每个资产上同名的账号生效。")}</FieldDescription>
      </Field>
      <GridPanel
        table={table}
        total={grid.total}
        isLoading={grid.isLoading}
        error={grid.query.error}
        onRetry={() => void grid.query.refetch()}
        emptyMessage={dim.text.empty}
      />
    </div>
  )
}

/** 资产授权：用户/用户组 → 资产，或资产 → 用户/用户组；“不限制”表示文件与剪贴板权限全开 */
export function AuthorisedSheet({
  subject,
  onOpenChange,
}: {
  subject: AuthorisedSubject | null
  onOpenChange: (open: boolean) => void
}) {
  const open = subject !== null
  const dims = subject ? dimensionsOf(subject) : []
  const title =
    subject?.kind === "asset"
      ? t("「{name}」的授权", { name: subject.name })
      : t("「{name}」可访问的资产", { name: subject?.name ?? "" })

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent className="w-full gap-0 sm:max-w-3xl">
        <SheetHeader>
          <SheetTitle>{title}</SheetTitle>
          <SheetDescription>{t("没有「资产接入」权限的用户只能访问被授权、且在有效期内的资产。授权策略控制文件传输与剪贴板权限，命令过滤限制 SSH 终端中可执行的命令。")}</SheetDescription>
        </SheetHeader>
        <div className="min-h-0 flex-1 overflow-y-auto px-4 pb-4">
          {subject &&
            (dims.length === 1 ? (
              <DimensionPanel key={`${subject.id}-${dims[0].key}`} dim={dims[0]} open={open} />
            ) : (
              <Tabs defaultValue={dims[0].key}>
                <TabsList>
                  {dims.map((d) => (
                    <TabsTrigger key={d.key} value={d.key}>
                      {d.noun}
                    </TabsTrigger>
                  ))}
                </TabsList>
                {dims.map((d) => (
                  <TabsContent key={d.key} value={d.key} className="pt-2">
                    <DimensionPanel key={`${subject.id}-${d.key}`} dim={d} open={open} />
                  </TabsContent>
                ))}
              </Tabs>
            ))}
        </div>
      </SheetContent>
    </Sheet>
  )
}
