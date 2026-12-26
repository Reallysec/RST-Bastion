// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { useEffect, useMemo, useState } from "react"
import { Controller, useForm, useWatch } from "react-hook-form"
import { zodResolver } from "@hookform/resolvers/zod"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { type ColumnDef, useTable } from "@tanstack/react-table"
import { KeyRoundIcon, MoreHorizontalIcon, PencilIcon, PlusIcon, Trash2Icon } from "lucide-react"
import { toast } from "sonner"
import { z } from "zod"

import { ConfirmDialog } from "@/components/confirm-dialog"
import { HostKeyDialog, type KnownHost } from "@/components/host-key-dialog"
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
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group"
import { Sheet, SheetContent, SheetDescription, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet"
import { Skeleton } from "@/components/ui/skeleton"
import { Spinner } from "@/components/ui/spinner"
import { Textarea } from "@/components/ui/textarea"
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip"
import { useAuth } from "@/features/auth/auth-context"
import { api, type Page } from "@/lib/api"
import { t, translateMessage } from "@/lib/i18n"
import { useDebouncedValue } from "@/lib/use-debounced-value"
import { useServerGrid } from "@/lib/use-server-grid"

type GatewayRow = {
  id: string
  gatewayType: "ssh" | "rdp" | string
  name: string
  ip: string
  port: number
  accountType: string
  username: string
  created: string
  connected: boolean
  message: string
}
type GatewayDetail = GatewayRow & { passwordSet?: boolean; privateKeySet?: boolean; passphraseSet?: boolean }

const gatewayApi = {
  paging: (q: Record<string, string | number | undefined>, signal?: AbortSignal) =>
    api.get<Page<GatewayRow>>("/access-gateways/paging", q, signal),
  get: (id: string) => api.get<GatewayDetail>(`/access-gateways/${id}`),
  create: (v: unknown) => api.post<string>("/access-gateways", v),
  update: (id: string, v: unknown) => api.put<null>(`/access-gateways/${id}`, v),
  remove: (id: string) => api.del<null>(`/access-gateways/${encodeURIComponent(id)}`),
  resetHostKey: (id: string) => api.del<null>(`/access-gateways/${encodeURIComponent(id)}/host-key`),
  hostKey: (id: string) => api.get<KnownHost | null>(`/access-gateways/${encodeURIComponent(id)}/host-key`),
}

const schema = z.object({
  gatewayType: z.enum(["ssh", "rdp"]),
  name: z.string().trim().min(1, t("请输入网关名称")).max(200),
  ip: z.string().trim().min(1, t("请输入主机地址")).max(200),
  port: z.coerce.number<string | number>().int().min(1, t("端口范围 1-65535")).max(65535, t("端口范围 1-65535")),
  accountType: z.enum(["password", "private-key"]),
  username: z.string().trim().max(200),
  password: z.string().max(500).optional(),
  privateKey: z.string().optional(),
  passphrase: z.string().max(500).optional(),
}).refine((v) => v.gatewayType === "rdp" || v.username !== "", { path: ["username"], message: t("请输入账号") })
type FormInput = z.input<typeof schema>
type FormValues = z.output<typeof schema>
const EMPTY: FormInput = { gatewayType: "ssh", name: "", ip: "", port: 22, accountType: "password", username: "", password: "", privateKey: "", passphrase: "" }

function GatewayFormSheet({ open, onOpenChange, id }: { open: boolean; onOpenChange: (o: boolean) => void; id: string | null }) {
  const queryClient = useQueryClient()
  const editing = Boolean(id)
  const detail = useQuery({ queryKey: ["gateway", id], queryFn: () => gatewayApi.get(id as string), enabled: open && editing })
  const { register, control, handleSubmit, reset, setValue, clearErrors, formState } = useForm<FormInput, unknown, FormValues>({
    resolver: zodResolver(schema),
    defaultValues: EMPTY,
  })
  const gatewayType = useWatch({ control, name: "gatewayType" })
  const accountType = useWatch({ control, name: "accountType" })

  useEffect(() => {
    if (!open) return
    if (!editing) reset(EMPTY)
    else if (detail.data) {
      const d = detail.data
      reset({
        ...EMPTY,
        gatewayType: d.gatewayType === "rdp" ? "rdp" : "ssh",
        name: d.name,
        ip: d.ip,
        port: d.port,
        accountType: d.accountType === "private-key" ? "private-key" : "password",
        username: d.username,
      })
    }
  }, [open, editing, detail.data, reset])

  const save = useMutation({
    mutationFn: (v: FormValues) => {
      // RD 网关只支持账号密码
      const body = v.gatewayType === "rdp" ? { ...v, accountType: "password", privateKey: "", passphrase: "" } : v
      return editing ? gatewayApi.update(id as string, body) : gatewayApi.create(body)
    },
    onSuccess: () => {
      toast.success(editing ? t("网关已更新，正在重新连接") : t("网关已创建，正在连接"))
      void queryClient.invalidateQueries({ queryKey: ["gateways"] })
      void queryClient.invalidateQueries({ queryKey: ["gateway", id] })
      onOpenChange(false)
    },
    onError: (e) => toast.error(e instanceof Error ? e.message : t("保存失败")),
  })
  const hint = (set?: boolean) => (editing && set ? t("已设置，留空表示不修改") : undefined)
  const loading = editing && detail.isLoading
  const usePassword = gatewayType === "rdp" || accountType === "password"

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent className="w-full gap-0 sm:max-w-md">
        <SheetHeader>
          <SheetTitle>{editing ? t("编辑接入网关") : t("新建接入网关")}</SheetTitle>
          <SheetDescription>{t("堡垒机无法直接访问的内网资产，可通过网关中转连接。")}</SheetDescription>
        </SheetHeader>
        {loading ? (
          <div className="flex flex-col gap-4 p-4">
            {Array.from({ length: 5 }, (_, i) => (
              <Skeleton key={i} className="h-9 w-full" />
            ))}
          </div>
        ) : (
          <form id="gateway-form" className="min-h-0 flex-1 overflow-y-auto px-4 pb-4" onSubmit={handleSubmit((v) => save.mutate(v))}>
            <FieldGroup className="gap-4">
              <Field>
                <FieldLabel>{t("网关类型")}</FieldLabel>
                <Controller
                  control={control}
                  name="gatewayType"
                  render={({ field }) => (
                    <RadioGroup
                      value={field.value}
                      onValueChange={(v) => {
                        field.onChange(v)
                        // 账号是否必填随类型变化，切换后清掉上一类型留下的校验错误
                        clearErrors("username")
                        if (!editing) setValue("port", v === "rdp" ? 443 : 22)
                      }}
                      className="flex gap-4"
                    >
                      {[
                        { v: "ssh", l: t("SSH 隧道") },
                        { v: "rdp", l: t("RD 网关") },
                      ].map((o) => (
                        <Field key={o.v} orientation="horizontal" className="w-auto gap-2">
                          <RadioGroupItem value={o.v} id={`gw-type-${o.v}`} />
                          <FieldLabel htmlFor={`gw-type-${o.v}`} className="font-normal">
                            {o.l}
                          </FieldLabel>
                        </Field>
                      ))}
                    </RadioGroup>
                  )}
                />
                {gatewayType === "rdp" && <FieldDescription>{t("RD 网关仅用于 RDP 资产，由 guacd 直接连接。")}</FieldDescription>}
              </Field>
              <Field data-invalid={!!formState.errors.name}>
                <FieldLabel htmlFor="gw-name">{t("名称")}</FieldLabel>
                <Input id="gw-name" {...register("name")} aria-invalid={!!formState.errors.name} />
                <FieldError errors={[formState.errors.name]} />
              </Field>
              <div className="grid grid-cols-[1fr_7rem] gap-3">
                <Field data-invalid={!!formState.errors.ip}>
                  <FieldLabel htmlFor="gw-ip">{t("主机")}</FieldLabel>
                  <Input id="gw-ip" placeholder={t("IP 或域名")} {...register("ip")} aria-invalid={!!formState.errors.ip} />
                  <FieldError errors={[formState.errors.ip]} />
                </Field>
                <Field data-invalid={!!formState.errors.port}>
                  <FieldLabel htmlFor="gw-port">{t("端口")}</FieldLabel>
                  <Input id="gw-port" inputMode="numeric" {...register("port")} aria-invalid={!!formState.errors.port} />
                  <FieldError errors={[formState.errors.port]} />
                </Field>
              </div>
              {gatewayType === "ssh" && (
                <Field>
                  <FieldLabel>{t("认证方式")}</FieldLabel>
                  <Controller
                    control={control}
                    name="accountType"
                    render={({ field }) => (
                      <RadioGroup value={field.value} onValueChange={field.onChange} className="flex gap-4">
                        {[
                          { v: "password", l: t("密码") },
                          { v: "private-key", l: t("密钥") },
                        ].map((o) => (
                          <Field key={o.v} orientation="horizontal" className="w-auto gap-2">
                            <RadioGroupItem value={o.v} id={`gw-acc-${o.v}`} />
                            <FieldLabel htmlFor={`gw-acc-${o.v}`} className="font-normal">
                              {o.l}
                            </FieldLabel>
                          </Field>
                        ))}
                      </RadioGroup>
                    )}
                  />
                </Field>
              )}
              <Field data-invalid={!!formState.errors.username}>
                <FieldLabel htmlFor="gw-username">{t("账号@@username")}</FieldLabel>
                <Input
                  id="gw-username"
                  autoComplete="off"
                  placeholder={gatewayType === "rdp" ? t("DOMAIN\\user 或 user") : undefined}
                  {...register("username")}
                  aria-invalid={!!formState.errors.username}
                />
                {gatewayType === "rdp" && <FieldDescription>{t("留空则用资产的账号密码登录网关。")}</FieldDescription>}
                <FieldError errors={[formState.errors.username]} />
              </Field>
              {usePassword ? (
                <Field>
                  <FieldLabel htmlFor="gw-password">{t("密码")}</FieldLabel>
                  <Input
                    id="gw-password"
                    type="password"
                    autoComplete="new-password"
                    placeholder={hint(detail.data?.passwordSet)}
                    {...register("password")}
                  />
                </Field>
              ) : (
                <>
                  <Field>
                    <FieldLabel htmlFor="gw-key">{t("私钥")}</FieldLabel>
                    <Textarea
                      id="gw-key"
                      rows={6}
                      className="font-mono text-xs"
                      placeholder={hint(detail.data?.privateKeySet) ?? "-----BEGIN OPENSSH PRIVATE KEY-----"}
                      {...register("privateKey")}
                    />
                  </Field>
                  <Field>
                    <FieldLabel htmlFor="gw-passphrase">{t("私钥口令")}</FieldLabel>
                    <Input
                      id="gw-passphrase"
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
          <Button type="submit" form="gateway-form" disabled={save.isPending || loading}>
            {save.isPending && <Spinner />}
            {t("保存")}
          </Button>
        </SheetFooter>
      </SheetContent>
    </Sheet>
  )
}

export function GatewaysPage() {
  const queryClient = useQueryClient()
  const { can } = useAuth()
  const [keyword, setKeyword] = useState("")
  const name = useDebouncedValue(keyword, 300)
  const [formOpen, setFormOpen] = useState(false)
  const [editingId, setEditingId] = useState<string | null>(null)
  const [pendingDelete, setPendingDelete] = useState<GatewayRow | null>(null)
  const [pendingHostKey, setPendingHostKey] = useState<GatewayRow | null>(null)
  const [viewingHostKey, setViewingHostKey] = useState<GatewayRow | null>(null)

  const grid = useServerGrid<GatewayRow>({
    key: ["gateways", name],
    fetch: (p, signal) => gatewayApi.paging({ ...p, name }, signal),
    sortFields: { name: "name", created: "created" },
    // 连接状态由后台维护，定期刷新
    refetchInterval: 10_000,
  })
  const resetHostKey = useMutation({
    mutationFn: (r: GatewayRow) => gatewayApi.resetHostKey(r.id),
    onSuccess: (_, r) => {
      toast.success(t("已重置 {name} 的主机密钥，下次连接时重新记录", { name: r.name }))
      setPendingHostKey(null)
      void queryClient.invalidateQueries({ queryKey: ["gateways"] })
      void queryClient.invalidateQueries({ queryKey: ["gateway-host-key", r.id] })
    },
    onError: (e) => toast.error(e instanceof Error ? e.message : t("重置失败")),
  })
  const remove = useMutation({
    mutationFn: (r: GatewayRow) => gatewayApi.remove(r.id),
    onSuccess: () => {
      toast.success(t("网关已删除"))
      setPendingDelete(null)
      void queryClient.invalidateQueries({ queryKey: ["gateways"] })
    },
    onError: (e) => toast.error(e instanceof Error ? e.message : t("删除失败")),
  })

  const columns = useMemo<ColumnDef<DataGridFeatures, GatewayRow>[]>(
    () => [
      {
        accessorKey: "name",
        id: "name",
        header: ({ column }) => <DataGridColumnHeader column={column} title={t("名称")} />,
        cell: ({ row }) => <span className="font-medium">{row.original.name}</span>,
        size: 200,
      },
      {
        accessorKey: "gatewayType",
        id: "gatewayType",
        header: t("类型"),
        cell: ({ row }) => (
          <Badge variant="secondary" size="sm">
            {row.original.gatewayType === "rdp" ? t("RD 网关") : "SSH"}
          </Badge>
        ),
        enableSorting: false,
        size: 90,
      },
      {
        id: "address",
        header: t("地址"),
        cell: ({ row }) => (
          <span className="font-mono text-xs">
            {row.original.username ? `${row.original.username}@` : ""}
            {row.original.ip}:{row.original.port}
          </span>
        ),
        enableSorting: false,
        size: 220,
      },
      {
        accessorKey: "connected",
        id: "connected",
        header: t("状态"),
        cell: ({ row }) =>
          row.original.gatewayType === "rdp" ? (
            <span className="text-muted-foreground text-xs">—</span>
          ) : row.original.connected ? (
            <Badge variant="success-light" size="sm">
              {t("已连接")}
            </Badge>
          ) : (
            <Tooltip>
              <TooltipTrigger asChild>
                <span>
                  <Badge variant="destructive-light" size="sm">
                    {t("未连接")}
                  </Badge>
                </span>
              </TooltipTrigger>
              {row.original.message && <TooltipContent className="max-w-xs">{translateMessage(row.original.message)}</TooltipContent>}
            </Tooltip>
          ),
        enableSorting: false,
        size: 100,
      },
      {
        accessorKey: "created",
        id: "created",
        header: ({ column }) => <DataGridColumnHeader column={column} title={t("创建时间")} />,
        cell: ({ row }) => <span className="text-muted-foreground text-xs tabular-nums">{row.original.created}</span>,
        size: 160,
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
                {can("access-gateway-edit") && (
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
                {can("access-gateway-edit") && row.original.gatewayType === "ssh" && (
                  <DropdownMenuItem onSelect={() => setViewingHostKey(row.original)}>
                    <KeyRoundIcon aria-hidden="true" />
                    {t("主机密钥")}
                  </DropdownMenuItem>
                )}
                {can("access-gateway-del") && (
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

  const table = useTable({
    features: dataGridFeatures,
    columns,
    data: grid.rows,
    getRowId: (r: GatewayRow) => r.id,
    ...grid.tableOptions,
  })

  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        title={t("接入网关")}
        description={t("通过 SSH 隧道或 RD 网关访问内网资产")}
        actions={
          can("access-gateway-add") && (
            <Button
              onClick={() => {
                setEditingId(null)
                setFormOpen(true)
              }}
            >
              <PlusIcon aria-hidden="true" />
              {t("新建网关")}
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
        emptyMessage={name ? t("没有符合条件的网关") : t("还没有接入网关")}
        toolbar={
          <SearchInput
            value={keyword}
            onChange={(v) => {
              setKeyword(v)
              grid.resetPage()
            }}
            placeholder={t("搜索网关名称")}
          />
        }
      />
      <GatewayFormSheet open={formOpen} onOpenChange={setFormOpen} id={editingId} />
      <HostKeyDialog
        name={viewingHostKey?.name ?? null}
        queryKey={["gateway-host-key", viewingHostKey?.id]}
        load={() => gatewayApi.hostKey(viewingHostKey!.id)}
        onReset={() => setPendingHostKey(viewingHostKey)}
        onOpenChange={(o) => !o && setViewingHostKey(null)}
      />
      <ConfirmDialog
        open={pendingHostKey !== null}
        onOpenChange={(o) => !o && setPendingHostKey(null)}
        title={t("重置主机密钥")}
        description={t("确定重置网关「{name}」的 SSH 主机密钥？只在确认网关已重装或更换了密钥时操作：重置后下次连接会信任当时收到的密钥。", { name: pendingHostKey?.name ?? "" })}
        confirmText={t("重置")}
        pending={resetHostKey.isPending}
        onConfirm={() => pendingHostKey && resetHostKey.mutate(pendingHostKey)}
      />
      <ConfirmDialog
        open={pendingDelete !== null}
        onOpenChange={(o) => !o && setPendingDelete(null)}
        title={t("删除接入网关")}
        description={t("确定删除「{name}」？使用它的资产将无法连接。", { name: pendingDelete?.name ?? "" })}
        confirmText={t("删除")}
        pending={remove.isPending}
        onConfirm={() => pendingDelete && remove.mutate(pendingDelete)}
      />
    </div>
  )
}
