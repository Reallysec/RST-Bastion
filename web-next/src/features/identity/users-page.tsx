// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { useEffect, useMemo, useState } from "react"
import { Controller, useForm, useWatch } from "react-hook-form"
import { zodResolver } from "@hookform/resolvers/zod"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { type ColumnDef, useTable } from "@tanstack/react-table"
import {
  FileKeyIcon,
  KeyRoundIcon,
  MoreHorizontalIcon,
  PencilIcon,
  PlusIcon,
  ServerIcon,
  ShieldCheckIcon,
  ShieldOffIcon,
  Trash2Icon,
  WandSparklesIcon,
} from "lucide-react"
import { toast } from "sonner"
import { z } from "zod"

import { ConfirmDialog } from "@/components/confirm-dialog"
import { GridPanel } from "@/components/grid-panel"
import { MultiSelect } from "@/components/multi-select"
import { PageHeader } from "@/components/page-header"
import { SearchInput } from "@/components/search-input"
import { Alert, AlertDescription } from "@/components/reui/alert"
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
import { InputGroup, InputGroupAddon, InputGroupButton, InputGroupInput } from "@/components/ui/input-group"
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group"
import { Sheet, SheetContent, SheetDescription, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet"
import { Skeleton } from "@/components/ui/skeleton"
import { Spinner } from "@/components/ui/spinner"
import { Switch } from "@/components/ui/switch"
import { useAuth } from "@/features/auth/auth-context"
import { isExternalSource } from "@/features/auth/types"
import { AuthorisedSheet, type AuthorisedSubject } from "@/features/authorised/authorised-sheet"
import { t } from "@/lib/i18n"
import { generatePassword } from "@/lib/password"
import { passwordProblem } from "@/lib/password-policy"
import { useDebouncedValue } from "@/lib/use-debounced-value"
import { useServerGrid } from "@/lib/use-server-grid"
import { roleApi, userApi, type UserRow, type UserType } from "./identity-api"
import { UserLoginPoliciesSheet } from "./user-login-policies-sheet"
import { UserPublicKeysSheet } from "./user-public-keys-sheet"

const TYPE_LABEL: Record<string, string> = { admin: t("管理员"), user: t("普通用户") }
const SOURCE_LABEL: Record<string, string> = { ldap: "LDAP", oidc: "OIDC" }

const errMsg = (e: unknown, fallback: string) => (e instanceof Error ? e.message : fallback)

// ── 密码输入（带“生成”按钮） ──

function PasswordInput({ id, value, onChange, invalid }: { id: string; value: string; onChange: (v: string) => void; invalid?: boolean }) {
  return (
    <InputGroup>
      <InputGroupInput
        id={id}
        type="text"
        autoComplete="new-password"
        spellCheck={false}
        className="font-mono"
        value={value}
        onChange={(e) => onChange(e.target.value)}
        aria-invalid={invalid}
      />
      <InputGroupAddon align="inline-end">
        <InputGroupButton size="xs" onClick={() => onChange(generatePassword())}>
          <WandSparklesIcon aria-hidden="true" />
          {t("生成")}
        </InputGroupButton>
      </InputGroupAddon>
    </InputGroup>
  )
}

// ── 新建 / 编辑 ──

const schema = z.object({
  username: z.string().trim().min(1, t("请输入登录账号")).max(200),
  nickname: z.string().trim().min(1, t("请输入用户昵称")).max(200),
  mail: z.union([z.literal(""), z.email(t("邮箱格式不正确"))]),
  phone: z.string().trim().max(32, t("手机号格式不正确")),
  type: z.enum(["admin", "user"]),
  roles: z.array(z.string()),
  password: z.string().max(100, t("密码过长")),
})
type FormValues = z.infer<typeof schema>
const EMPTY: FormValues = { username: "", nickname: "", mail: "", phone: "", type: "user", roles: [], password: "" }

function UserFormSheet({ open, onOpenChange, id }: { open: boolean; onOpenChange: (o: boolean) => void; id: string | null }) {
  const { user: me } = useAuth()
  const queryClient = useQueryClient()
  const editing = Boolean(id)
  const detail = useQuery({ queryKey: ["user", id], queryFn: () => userApi.get(id as string), enabled: open && editing })
  const roles = useQuery({ queryKey: ["roles", "all"], queryFn: roleApi.all, enabled: open })
  const { register, control, handleSubmit, reset, setError, formState } = useForm<FormValues>({
    resolver: zodResolver(schema),
    defaultValues: EMPTY,
  })
  const type = useWatch({ control, name: "type" })
  // 已创建但没能复制初始密码（HTTP 部署下没有 navigator.clipboard）：保持打开，让管理员手动记下
  const [createdPassword, setCreatedPassword] = useState("")

  useEffect(() => {
    if (!open) return
    setCreatedPassword("")
    if (!editing) reset({ ...EMPTY, password: generatePassword() })
    else if (detail.data)
      reset({
        username: detail.data.username,
        nickname: detail.data.nickname,
        mail: detail.data.mail ?? "",
        phone: detail.data.phone ?? "",
        type: detail.data.type === "admin" ? "admin" : "user",
        roles: detail.data.roles ?? [],
        password: "",
      })
  }, [open, editing, detail.data, reset])

  const save = useMutation({
    mutationFn: (v: FormValues) => {
      const body = { ...v, type: v.type as UserType, roles: v.type === "admin" ? v.roles : [] }
      if (editing) return userApi.update(id as string, { ...body, password: undefined })
      return userApi.create(body)
    },
    onSuccess: async (_, v) => {
      void queryClient.invalidateQueries({ queryKey: ["users"] })
      void queryClient.invalidateQueries({ queryKey: ["user", id] })
      if (editing) {
        toast.success(t("用户已更新"))
        onOpenChange(false)
        return
      }
      // 通知邮件里不含密码，初始密码由管理员另行告知用户
      try {
        await navigator.clipboard.writeText(v.password)
      } catch {
        setCreatedPassword(v.password)
        toast.warning(t("用户已创建，但无法复制初始密码，请手动记下"))
        return
      }
      toast.success(t("用户已创建，初始密码已复制到剪贴板"))
      onOpenChange(false)
    },
    onError: (e) => toast.error(errMsg(e, t("保存失败"))),
  })

  const loading = editing && detail.isLoading
  const roleOptions = (roles.data ?? []).map((r) => ({ value: r.id, label: r.name }))

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent className="w-full gap-0 sm:max-w-md">
        <SheetHeader>
          <SheetTitle>{editing ? t("编辑用户") : t("新建用户")}</SheetTitle>
          <SheetDescription>{t("管理员可登录后台，菜单与操作权限由角色决定；普通用户只能访问被授权的资产。")}</SheetDescription>
        </SheetHeader>
        {createdPassword ? (
          <div className="min-h-0 flex-1 px-4 pb-4">
            <Alert>
              <AlertDescription>
                {t("用户已创建。复制失败，请记下初始密码并通过安全渠道告知用户：")}
                <span className="font-mono select-all">{createdPassword}</span>
              </AlertDescription>
            </Alert>
          </div>
        ) : loading ? (
          <div className="flex flex-col gap-4 p-4">
            {Array.from({ length: 5 }, (_, i) => (
              <Skeleton key={i} className="h-9 w-full" />
            ))}
          </div>
        ) : (
          <form
            id="user-form"
            className="min-h-0 flex-1 overflow-y-auto px-4 pb-4"
            onSubmit={handleSubmit((v) => {
              const problem = editing ? "" : passwordProblem(v.password, me?.passwordPolicy)
              if (problem) {
                setError("password", { message: t("密码{problem}", { problem }) })
                return
              }
              save.mutate(v)
            })}
          >
            <FieldGroup className="gap-4">
              <Field data-invalid={!!formState.errors.username}>
                <FieldLabel htmlFor="user-username">{t("登录账号")}</FieldLabel>
                <Input
                  id="user-username"
                  autoComplete="off"
                  readOnly={editing && isExternalSource(detail.data?.source)}
                  {...register("username")}
                  aria-invalid={!!formState.errors.username}
                />
                <FieldError errors={[formState.errors.username]} />
              </Field>
              <Field data-invalid={!!formState.errors.nickname}>
                <FieldLabel htmlFor="user-nickname">{t("昵称")}</FieldLabel>
                <Input id="user-nickname" {...register("nickname")} aria-invalid={!!formState.errors.nickname} />
                <FieldError errors={[formState.errors.nickname]} />
              </Field>
              <Field data-invalid={!!formState.errors.mail}>
                <FieldLabel htmlFor="user-mail">{t("邮箱")}</FieldLabel>
                <Input id="user-mail" type="email" {...register("mail")} aria-invalid={!!formState.errors.mail} />
                <FieldDescription>{t("用于接收通知，可不填。")}</FieldDescription>
                <FieldError errors={[formState.errors.mail]} />
              </Field>
              <Field data-invalid={!!formState.errors.phone}>
                <FieldLabel htmlFor="user-phone">{t("手机号")}</FieldLabel>
                <Input id="user-phone" type="tel" {...register("phone")} aria-invalid={!!formState.errors.phone} />
                <FieldDescription>{t("用于接收短信验证码，可不填。")}</FieldDescription>
                <FieldError errors={[formState.errors.phone]} />
              </Field>
              <Field>
                <FieldLabel>{t("用户类型")}</FieldLabel>
                <Controller
                  control={control}
                  name="type"
                  render={({ field }) => (
                    <RadioGroup value={field.value} onValueChange={field.onChange} className="flex gap-4">
                      {(["user", "admin"] as const).map((ty) => (
                        <Field key={ty} orientation="horizontal" className="w-auto gap-2">
                          <RadioGroupItem value={ty} id={`user-type-${ty}`} />
                          <FieldLabel htmlFor={`user-type-${ty}`} className="font-normal">
                            {TYPE_LABEL[ty]}
                          </FieldLabel>
                        </Field>
                      ))}
                    </RadioGroup>
                  )}
                />
              </Field>
              {type === "admin" && (
                <Field>
                  <FieldLabel htmlFor="user-roles">{t("角色")}</FieldLabel>
                  <Controller
                    control={control}
                    name="roles"
                    render={({ field }) => (
                      <MultiSelect
                        id="user-roles"
                        options={roleOptions}
                        value={field.value}
                        onChange={field.onChange}
                        loading={roles.isLoading}
                        placeholder={t("选择角色")}
                      />
                    )}
                  />
                  <FieldDescription>{t("没有角色的管理员登录后看不到任何菜单。")}</FieldDescription>
                </Field>
              )}
              {!editing && (
                <Field data-invalid={!!formState.errors.password}>
                  <FieldLabel htmlFor="user-password">{t("初始密码")}</FieldLabel>
                  <Controller
                    control={control}
                    name="password"
                    render={({ field }) => (
                      <PasswordInput
                        id="user-password"
                        value={field.value}
                        onChange={field.onChange}
                        invalid={!!formState.errors.password}
                      />
                    )}
                  />
                  <FieldDescription>{t("请通过安全渠道告知用户，并提醒其首次登录后修改。")}</FieldDescription>
                  <FieldError errors={[formState.errors.password]} />
                </Field>
              )}
            </FieldGroup>
          </form>
        )}
        <SheetFooter className="flex-row justify-end border-t">
          {createdPassword ? (
            <Button onClick={() => onOpenChange(false)}>{t("我已记下")}</Button>
          ) : (
            <>
              <Button variant="outline" onClick={() => onOpenChange(false)}>
                {t("取消")}
              </Button>
              <Button type="submit" form="user-form" disabled={save.isPending || loading}>
                {save.isPending && <Spinner />}
                {t("保存")}
              </Button>
            </>
          )}
        </SheetFooter>
      </SheetContent>
    </Sheet>
  )
}

// ── 重置密码 ──

/** 由调用方在打开时挂载（每次打开生成新密码） */
function ResetPasswordDialog({ users, onOpenChange }: { users: UserRow[]; onOpenChange: (o: boolean) => void }) {
  const { user: me } = useAuth()
  const [password, setPassword] = useState(generatePassword)
  // 已重置但没能复制到剪贴板（HTTP 部署下没有 navigator.clipboard）：保持打开，让管理员手动记下
  const [copyFailed, setCopyFailed] = useState(false)
  const save = useMutation({
    mutationFn: () => userApi.changePassword(users.map((u) => u.id), password),
    onSuccess: async () => {
      try {
        await navigator.clipboard.writeText(password)
      } catch {
        setCopyFailed(true)
        toast.warning(t("密码已重置，但无法复制到剪贴板，请手动记下新密码"))
        return
      }
      toast.success(t("密码已重置，已复制到剪贴板；相关用户已被强制下线"))
      onOpenChange(false)
    },
    onError: (e) => toast.error(errMsg(e, t("重置失败"))),
  })
  const target =
    users.length === 1
      ? t("「{name}」", { name: users[0].nickname || users[0].username })
      : t("所选的 {count} 个用户", { count: users.length })

  return (
    <Dialog open onOpenChange={onOpenChange}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{t("重置密码")}</DialogTitle>
          <DialogDescription>{t("为{target}设置新密码，重置后其现有登录会话立即失效。", { target })}</DialogDescription>
        </DialogHeader>
        <Field>
          <FieldLabel htmlFor="reset-password">{t("新密码")}</FieldLabel>
          <PasswordInput id="reset-password" value={password} onChange={setPassword} />
        </Field>
        {copyFailed && (
          <Alert>
            <AlertDescription>
              {t("密码已重置，相关用户已被强制下线。复制失败，请记下新密码：")}<span className="font-mono select-all">{password}</span>
            </AlertDescription>
          </Alert>
        )}
        <DialogFooter>
          {copyFailed ? (
            <Button onClick={() => onOpenChange(false)}>{t("我已记下")}</Button>
          ) : (
            <>
              <Button variant="outline" onClick={() => onOpenChange(false)}>
                {t("取消")}
              </Button>
              <Button disabled={passwordProblem(password, me?.passwordPolicy) !== "" || save.isPending} onClick={() => save.mutate()}>
                {save.isPending && <Spinner />}
                {t("重置")}
              </Button>
            </>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

// ── 列表 ──

type Pending = { kind: "delete" | "totp"; users: UserRow[] }

export function UsersPage() {
  const queryClient = useQueryClient()
  const { user: me, can } = useAuth()
  const [keyword, setKeyword] = useState("")
  const nickname = useDebouncedValue(keyword, 300)
  const [formOpen, setFormOpen] = useState(false)
  const [editingId, setEditingId] = useState<string | null>(null)
  const [pending, setPending] = useState<Pending | null>(null)
  const [resetting, setResetting] = useState<UserRow[] | null>(null)
  const [authorising, setAuthorising] = useState<AuthorisedSubject | null>(null)
  const [policyUser, setPolicyUser] = useState<UserRow | null>(null)
  const [keysUser, setKeysUser] = useState<UserRow | null>(null)

  const grid = useServerGrid<UserRow>({
    key: ["users", nickname],
    fetch: (p, signal) => userApi.paging({ ...p, nickname }, signal),
    sortFields: { username: "username", nickname: "nickname", created: "created" },
  })
  const refresh = () => void queryClient.invalidateQueries({ queryKey: ["users"] })

  const setStatus = useMutation({
    mutationFn: (v: { id: string; enabled: boolean }) => userApi.setStatus(v.id, v.enabled ? "enabled" : "disabled"),
    onSuccess: (_, v) => {
      toast.success(v.enabled ? t("已启用") : t("已停用，该用户已被强制下线"))
      refresh()
    },
    onError: (e) => toast.error(errMsg(e, t("操作失败"))),
  })
  const confirm = useMutation({
    mutationFn: (p: Pending) =>
      p.kind === "delete" ? userApi.remove(p.users.map((u) => u.id)) : userApi.resetTotp(p.users.map((u) => u.id)),
    onSuccess: (_, p) => {
      toast.success(p.kind === "delete" ? t("已删除 {count} 个用户", { count: p.users.length }) : t("已重置双因素认证"))
      grid.setRowSelection({})
      setPending(null)
      refresh()
    },
    onError: (e) => toast.error(errMsg(e, t("操作失败"))),
  })

  const columns = useMemo<ColumnDef<DataGridFeatures, UserRow>[]>(
    () => [
      {
        id: "select",
        header: () => <DataGridTableRowSelectAll />,
        cell: ({ row }) => <DataGridTableRowSelect row={row} />,
        enableSorting: false,
        size: 36,
      },
      {
        accessorKey: "username",
        id: "username",
        header: ({ column }) => <DataGridColumnHeader column={column} title={t("账号@@username")} />,
        cell: ({ row }) => (
          <div className="flex items-center gap-2">
            <span className="font-mono text-xs">{row.original.username}</span>
            {isExternalSource(row.original.source) && (
              <Badge variant="info-light" size="sm">
                {SOURCE_LABEL[row.original.source] ?? row.original.source}
              </Badge>
            )}
          </div>
        ),
        size: 140,
      },
      {
        accessorKey: "nickname",
        id: "nickname",
        header: ({ column }) => <DataGridColumnHeader column={column} title={t("昵称")} />,
        cell: ({ row }) => (
          <div className="flex items-center gap-2">
            <span className="font-medium">{row.original.nickname}</span>
            {row.original.online && (
              <Badge variant="success-light" size="sm">
                {t("在线")}
              </Badge>
            )}
          </div>
        ),
        size: 180,
      },
      {
        accessorKey: "type",
        id: "type",
        header: t("类型"),
        cell: ({ row }) => (
          <Badge variant={row.original.type === "admin" ? "primary-light" : "secondary"} size="sm">
            {TYPE_LABEL[row.original.type] ?? row.original.type}
          </Badge>
        ),
        enableSorting: false,
        size: 100,
      },
      {
        accessorKey: "totpSecret",
        id: "totp",
        header: t("双因素"),
        cell: ({ row }) =>
          row.original.totpSecret === "1" ? (
            <Badge variant="success-light" size="sm">
              {t("已开启")}
            </Badge>
          ) : (
            <span className="text-muted-foreground text-xs">{t("未开启")}</span>
          ),
        enableSorting: false,
        size: 90,
      },
      {
        accessorKey: "mail",
        id: "mail",
        header: t("邮箱"),
        cell: ({ row }) => <span className="text-muted-foreground text-xs">{row.original.mail || "—"}</span>,
        enableSorting: false,
        size: 180,
      },
      {
        accessorKey: "status",
        id: "status",
        header: t("启用"),
        cell: ({ row }) => {
          const self = row.original.id === me?.id
          return (
            <Switch
              size="sm"
              checked={row.original.status !== "disabled"}
              disabled={self || !can("user-enable-disable") || setStatus.isPending}
              aria-label={t("{name} 启用状态", { name: row.original.nickname })}
              onCheckedChange={(enabled) => setStatus.mutate({ id: row.original.id, enabled })}
            />
          )
        },
        enableSorting: false,
        size: 70,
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
        cell: ({ row }) => {
          const u = row.original
          const self = u.id === me?.id
          return (
            <div className="flex justify-end">
              <DropdownMenu>
                <DropdownMenuTrigger asChild>
                  <Button size="icon-sm" variant="ghost" aria-label={t("{name} 的更多操作", { name: u.nickname })}>
                    <MoreHorizontalIcon aria-hidden="true" />
                  </Button>
                </DropdownMenuTrigger>
                <DropdownMenuContent align="end">
                  {can("user-edit") && (
                    <DropdownMenuItem
                      onSelect={() => {
                        setEditingId(u.id)
                        setFormOpen(true)
                      }}
                    >
                      <PencilIcon aria-hidden="true" />
                      {t("编辑")}
                    </DropdownMenuItem>
                  )}
                  {can("user-authorised-asset") && u.type !== "admin" && (
                    <DropdownMenuItem onSelect={() => setAuthorising({ kind: "user", id: u.id, name: u.nickname })}>
                      <ServerIcon aria-hidden="true" />
                      {t("资产授权")}
                    </DropdownMenuItem>
                  )}
                  {can("user-login-policy") && (
                    <DropdownMenuItem onSelect={() => setPolicyUser(u)}>
                      <ShieldCheckIcon aria-hidden="true" />
                      {t("登录策略")}
                    </DropdownMenuItem>
                  )}
                  {can("user-public-key") && (
                    <DropdownMenuItem onSelect={() => setKeysUser(u)}>
                      <FileKeyIcon aria-hidden="true" />
                      {t("SSH 公钥")}
                    </DropdownMenuItem>
                  )}
                  {can("user-change-password") && !isExternalSource(u.source) && (
                    <DropdownMenuItem onSelect={() => setResetting([u])}>
                      <KeyRoundIcon aria-hidden="true" />
                      {t("重置密码")}
                    </DropdownMenuItem>
                  )}
                  {can("user-reset-totp") && u.totpSecret === "1" && (
                    <DropdownMenuItem onSelect={() => setPending({ kind: "totp", users: [u] })}>
                      <ShieldOffIcon aria-hidden="true" />
                      {t("重置双因素认证")}
                    </DropdownMenuItem>
                  )}
                  {can("user-del") && !self && (
                    <>
                      <DropdownMenuSeparator />
                      <DropdownMenuItem variant="destructive" onSelect={() => setPending({ kind: "delete", users: [u] })}>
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
    [me?.id, can, setStatus]
  )

  const table = useTable({
    features: dataGridFeatures,
    columns,
    data: grid.rows,
    getRowId: (r: UserRow) => r.id,
    enableRowSelection: (row) => row.original.id !== me?.id,
    ...grid.tableOptions,
  })
  const selected = grid.selected((r) => r.id)
  // 外部账号的密码由 LDAP 或身份提供方管理，批量重置时跳过
  const resettable = selected.filter((u) => !isExternalSource(u.source))
  const pendingTarget =
    pending?.users.length === 1
      ? t("「{name}」", { name: pending.users[0].nickname })
      : t("所选的 {count} 个用户", { count: pending?.users.length ?? 0 })

  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        title={t("用户管理")}
        description={t("登录账号、角色与启用状态")}
        actions={
          can("user-add") && (
            <Button
              onClick={() => {
                setEditingId(null)
                setFormOpen(true)
              }}
            >
              <PlusIcon aria-hidden="true" />
              {t("新建用户")}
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
        emptyMessage={nickname ? t("没有符合条件的用户") : t("还没有用户")}
        toolbar={
          <>
            <SearchInput
              value={keyword}
              onChange={(v) => {
                setKeyword(v)
                grid.resetPage()
              }}
              placeholder={t("搜索昵称")}
            />
            {selected.length > 0 && (
              <div className="flex gap-2 sm:ml-auto">
                {can("user-change-password") && resettable.length > 0 && (
                  <Button variant="outline" onClick={() => setResetting(resettable)}>
                    <KeyRoundIcon aria-hidden="true" />
                    {t("重置密码")}
                  </Button>
                )}
                {can("user-del") && (
                  <Button variant="outline" onClick={() => setPending({ kind: "delete", users: selected })}>
                    <Trash2Icon aria-hidden="true" />
                    {t("删除所选（{count}）", { count: selected.length })}
                  </Button>
                )}
              </div>
            )}
          </>
        }
      />
      <UserFormSheet open={formOpen} onOpenChange={setFormOpen} id={editingId} />
      {resetting && <ResetPasswordDialog users={resetting} onOpenChange={(o) => !o && setResetting(null)} />}
      <AuthorisedSheet subject={authorising} onOpenChange={(o) => !o && setAuthorising(null)} />
      {keysUser && <UserPublicKeysSheet user={keysUser} onOpenChange={(o) => !o && setKeysUser(null)} />}
      {policyUser && (
        <UserLoginPoliciesSheet
          user={policyUser}
          canUnbind={can("user-unbind-login-policy")}
          onOpenChange={(o) => !o && setPolicyUser(null)}
        />
      )}
      <ConfirmDialog
        open={pending !== null}
        onOpenChange={(o) => !o && setPending(null)}
        title={pending?.kind === "delete" ? t("删除用户") : t("重置双因素认证")}
        description={
          pending?.kind === "delete"
            ? t("确定删除{target}？其登录会话、API 令牌、资产授权和个人文件空间将一并删除。", { target: pendingTarget })
            : t("确定重置{target}的双因素认证？下次登录时需要重新绑定。", { target: pendingTarget })
        }
        confirmText={pending?.kind === "delete" ? t("删除") : t("重置")}
        destructive={pending?.kind === "delete"}
        pending={confirm.isPending}
        onConfirm={() => pending && confirm.mutate(pending)}
      />
    </div>
  )
}
