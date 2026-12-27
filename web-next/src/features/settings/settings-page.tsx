// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { useMemo, useRef, useState } from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { DownloadIcon, ShieldAlertIcon, UploadIcon } from "lucide-react"
import { useSearchParams } from "react-router"
import { toast } from "sonner"

import { PageHeader } from "@/components/page-header"
import { Alert, AlertDescription } from "@/components/reui/alert"
import { Frame, FramePanel } from "@/components/reui/frame"
import { Button } from "@/components/ui/button"
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { Field, FieldDescription, FieldGroup, FieldLabel } from "@/components/ui/field"
import { InputGroup, InputGroupAddon, InputGroupInput, InputGroupText } from "@/components/ui/input-group"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Input } from "@/components/ui/input"
import { Spinner } from "@/components/ui/spinner"
import { Switch } from "@/components/ui/switch"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { useAuth } from "@/features/auth/auth-context"
import { SUPER_ADMIN_ID } from "@/features/auth/types"
import { LicensePanel } from "@/features/settings/license-panel"
import { ObjectStoragePanel } from "@/features/settings/object-storage-panel"
import { SsoPanel } from "@/features/settings/sso-panel"
import { NotificationPanel } from "@/features/settings/notification-panel"
import { UpgradePanel } from "@/features/settings/upgrade-panel"
import { AuditForwardPanel } from "@/features/settings/audit-forward-panel"
import { api, tokenStore } from "@/lib/api"
import { t, translateMessage } from "@/lib/i18n"

type Props = Record<string, string | boolean>

// ── 配置项定义：key 与后端 properties 表一致 ──

type Opt = { value: string; label: string }
type Item =
  | { key: string; label: string; type: "switch"; hint?: string }
  | { key: string; label: string; type: "select"; options: Opt[]; hint?: string; /** 选项天数低于该值时提示 */ warnBelow?: number }
  | { key: string; label: string; type: "text" | "number" | "password"; suffix?: string; placeholder?: string; hint?: string }

/** 等保检查通常要求日志至少留存 6 个月 */
const AUDIT_MIN_DAYS = 180

const KEEP: Opt[] = [
  { value: "", label: t("永久") },
  { value: "30", label: t("30 天") },
  { value: "60", label: t("60 天") },
  { value: "180", label: t("180 天") },
  { value: "360", label: t("360 天") },
]

const SECTIONS: { id: string; label: string; description: string; items: Item[] }[] = [
  {
    id: "rdp",
    label: "RDP",
    description: t("远程桌面的显示效果。关闭特效可降低带宽占用。"),
    items: [
      { key: "enable-wallpaper", label: t("桌面墙纸"), type: "switch" },
      { key: "enable-theming", label: t("桌面主题"), type: "switch" },
      { key: "enable-font-smoothing", label: t("字体平滑（ClearType）"), type: "switch" },
      { key: "enable-full-window-drag", label: t("拖动时显示窗口内容"), type: "switch" },
      { key: "enable-desktop-composition", label: t("桌面合成（Aero）"), type: "switch" },
      { key: "enable-menu-animations", label: t("菜单动画"), type: "switch" },
      { key: "disable-bitmap-caching", label: t("禁用位图缓存"), type: "switch" },
      { key: "disable-offscreen-caching", label: t("禁用离屏缓存"), type: "switch" },
    ],
  },
  {
    id: "terminal",
    label: t("终端"),
    description: t("通过 guacd 打开的字符终端（Telnet、图形化 SSH）。Web SSH 终端不受影响。"),
    items: [
      {
        key: "color-scheme",
        label: t("配色方案"),
        type: "select",
        options: [
          { value: "gray-black", label: t("黑底灰字") },
          { value: "green-black", label: t("黑底绿字") },
          { value: "white-black", label: t("黑底白字") },
          { value: "black-white", label: t("白底黑字") },
        ],
      },
      { key: "font-name", label: t("字体"), type: "text", placeholder: "DejaVu Sans Mono" },
      { key: "font-size", label: t("字号"), type: "number", placeholder: "12" },
      {
        key: "backspace",
        label: t("退格键映射"),
        type: "select",
        options: [
          { value: "", label: t("默认") },
          { value: "127", label: t("删除键（Ctrl-?）") },
          { value: "8", label: t("退格键（Ctrl-H）") },
        ],
      },
      {
        key: "terminal-type",
        label: t("终端类型"),
        type: "select",
        options: ["", "ansi", "linux", "vt100", "vt220", "xterm", "xterm-256color"].map((v) => ({ value: v, label: v || t("默认") })),
      },
    ],
  },
  {
    id: "vnc",
    label: "VNC",
    description: t("VNC 连接参数。"),
    items: [
      {
        key: "color-depth",
        label: t("色彩深度"),
        type: "select",
        options: [
          { value: "", label: t("默认") },
          { value: "8", label: t("256 色") },
          { value: "16", label: t("低色（16 位）") },
          { value: "24", label: t("真彩（24 位）") },
          { value: "32", label: t("真彩（32 位）") },
        ],
      },
      {
        key: "cursor",
        label: t("光标"),
        type: "select",
        options: [
          { value: "", label: t("默认") },
          { value: "local", label: t("本地") },
          { value: "remote", label: t("远程") },
        ],
      },
      { key: "swap-red-blue", label: t("交换红蓝成分"), type: "switch" },
      { key: "dest-host", label: t("中继目标主机"), type: "text", hint: t("通过 VNC 中继（repeater）连接时填写") },
      { key: "dest-port", label: t("中继目标端口"), type: "number" },
    ],
  },
  {
    id: "password",
    label: t("密码与登录"),
    description: t("本地账号的密码策略与登录失败锁定。修改后对之后设置的密码生效，已有密码在下次修改时检查。"),
    items: [
      { key: "password-min-length", label: t("密码最短长度"), type: "number", suffix: t("位"), placeholder: "8", hint: t("不能低于 8 位") },
      {
        key: "password-char-classes",
        label: t("密码复杂度"),
        type: "select",
        options: [
          { value: "1", label: t("不限制字符类别") },
          { value: "2", label: t("至少包含 2 类字符") },
          { value: "3", label: t("至少包含 3 类字符") },
          { value: "4", label: t("大写、小写、数字、符号全部包含") },
        ],
        hint: t("字符类别：大写字母、小写字母、数字、符号"),
      },
      { key: "password-expire-days", label: t("密码有效期"), type: "number", suffix: t("天"), placeholder: "0", hint: t("到期后登录必须先修改密码；0 表示不过期") },
      { key: "password-history", label: t("不得重复最近几次密码"), type: "number", suffix: t("次"), placeholder: "0", hint: t("0 表示不检查；最多 24 次") },
      { key: "password-force-change", label: t("首次登录强制修改密码"), type: "switch", hint: t("管理员新建用户或重置密码后，用户首次登录必须先改成自己的密码") },
      { key: "login-lock-count", label: t("登录失败锁定次数"), type: "number", suffix: t("次"), placeholder: "5", hint: t("同一来源连续输错达到次数后锁定；网页与内置 SSH 共用") },
      { key: "login-lock-minutes", label: t("锁定时长"), type: "number", suffix: t("分钟"), placeholder: "5" },
    ],
  },
  {
    id: "session",
    label: t("会话安全"),
    description: t("对网页终端、图形会话和内置 SSH 的在线会话生效。"),
    items: [
      { key: "enable-watermark", label: t("会话水印"), type: "switch", hint: t("在终端和远程桌面页面叠加用户名与时间水印，便于追溯截屏外泄") },
      { key: "session-idle-timeout", label: t("空闲超时"), type: "number", suffix: t("分钟"), placeholder: "0", hint: t("超过时长没有键盘或鼠标操作时自动断开；0 表示不限制") },
      { key: "session-max-duration", label: t("最长会话时长"), type: "number", suffix: t("分钟"), placeholder: "0", hint: t("单个会话最长连接时间，到时自动断开；0 表示不限制") },
    ],
  },
  {
    id: "recording",
    label: t("录像"),
    description: t("会话录像用于审计回放。"),
    items: [
      { key: "enable-recording", label: t("开启会话录像"), type: "switch", hint: t("关闭后新会话不再录像，已有录像不受影响") },
      { key: "session-saved-limit", label: t("录像保留时长"), type: "select", options: KEEP, hint: t("到期只删除录像文件，会话和命令记录继续保留") },
      {
        key: "audit-saved-limit",
        label: t("会话和命令记录保留时长"),
        type: "select",
        options: KEEP,
        warnBelow: AUDIT_MIN_DAYS,
        hint: t("包括会话、命令记录和 SQL 日志。短于录像保留时长时，按录像保留时长执行"),
      },
    ],
  },
  {
    id: "mail",
    label: t("邮件"),
    description: t("用于发送账号开通等通知。465 端口使用 SSL。"),
    items: [
      { key: "mail-host", label: t("SMTP 服务器"), type: "text", placeholder: "smtp.example.com" },
      { key: "mail-port", label: t("端口"), type: "number", placeholder: "465" },
      { key: "mail-username", label: t("账号@@username"), type: "text" },
      { key: "mail-password", label: t("密码"), type: "password" },
    ],
  },
  {
    id: "log",
    label: t("日志"),
    description: t("过期日志由后台定时清理。"),
    items: [
      { key: "login-log-saved-limit", label: t("登录日志保留时长"), type: "select", options: KEEP, warnBelow: AUDIT_MIN_DAYS },
      { key: "cron-log-saved-limit", label: t("计划任务日志保留时长"), type: "select", options: KEEP },
      {
        key: "audit-delete-locked",
        label: t("禁止手动删除审计记录"),
        type: "switch",
        hint: t("开启后不能手动删除或清空历史会话、登录日志和文件日志，到期自动清理不受影响"),
      },
    ],
  },
  {
    id: "other",
    label: t("其他"),
    description: "",
    items: [
      {
        key: "system-language",
        label: t("系统语言"),
        type: "select",
        options: [
          { value: "zh", label: "中文" },
          { value: "en", label: "English" },
        ],
        hint: t("内置 SSH 菜单、通知邮件和终端里的拦截提示使用这个语言。网页界面的语言由每个人自己切换。"),
      },
      { key: "user-default-storage-size", label: t("用户空间默认大小"), type: "number", suffix: "MB", hint: t("新建用户时自动创建的文件空间大小，0 或 -1 表示不限制") },
      { key: "ops-files-quota-gb", label: t("待分发文件总量上限"), type: "number", suffix: "GB", placeholder: "20" },
    ],
  },
]

const SWITCH_KEYS = new Set(SECTIONS.flatMap((s) => s.items.filter((i) => i.type === "switch").map((i) => i.key)))
// Radix Select 不接受空字符串作为选项值
const EMPTY_OPT = "__default__"

/** 后端空值存为 "-"，布尔值存为 "true"/"false" */
function normalize(raw: Record<string, unknown>): Props {
  const out: Props = {}
  for (const [k, v] of Object.entries(raw)) {
    const s = v === "-" || v === null || v === undefined ? "" : String(v)
    out[k] = SWITCH_KEYS.has(k) ? s === "true" : typeof v === "boolean" ? v : s
  }
  return out
}

function SectionForm({ section, initial, canEdit }: { section: (typeof SECTIONS)[number]; initial: Props; canEdit: boolean }) {
  const queryClient = useQueryClient()
  // 由父组件按数据版本重新挂载（key），这里只取初始值
  const [values, setValues] = useState<Props>(initial)
  const set = (k: string, v: string | boolean) => setValues((p) => ({ ...p, [k]: v }))

  const save = useMutation({
    mutationFn: () => {
      const body: Record<string, string> = {}
      for (const it of section.items) {
        const v = values[it.key]
        body[it.key] = typeof v === "boolean" ? String(v) : (v ?? "")
      }
      return api.put<null>("/properties", body)
    },
    onSuccess: () => {
      toast.success(t("已保存"))
      void queryClient.invalidateQueries({ queryKey: ["properties"] })
      // 水印、禁止删除审计记录等设置随账号信息下发
      void queryClient.invalidateQueries({ queryKey: ["account", "info"] })
    },
    onError: (e) => toast.error(e instanceof Error ? e.message : t("保存失败")),
  })

  return (
    <form
      className="flex flex-col gap-6"
      onSubmit={(e) => {
        e.preventDefault()
        save.mutate()
      }}
    >
      {section.description && <p className="text-muted-foreground text-sm">{section.description}</p>}
      <FieldGroup className="max-w-xl gap-4">
        {section.items.map((it) => {
          const id = `prop-${it.key}`
          if (it.type === "switch")
            return (
              <Field key={it.key} orientation="horizontal" className="justify-between">
                <div className="flex flex-col gap-0.5">
                  <FieldLabel htmlFor={id}>{it.label}</FieldLabel>
                  {it.hint && <FieldDescription>{it.hint}</FieldDescription>}
                </div>
                <Switch id={id} checked={values[it.key] === true} disabled={!canEdit} onCheckedChange={(v) => set(it.key, v)} />
              </Field>
            )
          if (it.type === "select")
            return (
              <Field key={it.key}>
                <FieldLabel htmlFor={id}>{it.label}</FieldLabel>
                <Select
                  value={String(values[it.key] ?? "") || EMPTY_OPT}
                  disabled={!canEdit}
                  onValueChange={(v) => set(it.key, v === EMPTY_OPT ? "" : v)}
                >
                  <SelectTrigger id={id} className="w-full sm:w-64">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {it.options.map((o) => (
                      <SelectItem key={o.value || EMPTY_OPT} value={o.value || EMPTY_OPT}>
                        {o.label}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
                {it.hint && <FieldDescription>{it.hint}</FieldDescription>}
                {it.warnBelow !== undefined && Number(values[it.key]) > 0 && Number(values[it.key]) < it.warnBelow && (
                  <FieldDescription className="text-warning-foreground">{t("等保检查通常要求日志至少留存 6 个月，建议不少于 180 天")}</FieldDescription>
                )}
              </Field>
            )
          const placeholder =
            it.type === "password" && initial[`${it.key}Set`] === true ? t("已设置，留空表示不修改") : it.placeholder
          const input = (
            <InputGroupInput
              id={id}
              type={it.type === "password" ? "password" : "text"}
              inputMode={it.type === "number" ? "numeric" : undefined}
              autoComplete={it.type === "password" ? "new-password" : "off"}
              placeholder={placeholder}
              disabled={!canEdit}
              value={String(values[it.key] ?? "")}
              onChange={(e) => set(it.key, e.target.value)}
            />
          )
          return (
            <Field key={it.key}>
              <FieldLabel htmlFor={id}>{it.label}</FieldLabel>
              <InputGroup className="sm:w-64">
                {input}
                {it.suffix && (
                  <InputGroupAddon align="inline-end">
                    <InputGroupText>{it.suffix}</InputGroupText>
                  </InputGroupAddon>
                )}
              </InputGroup>
              {it.hint && <FieldDescription>{it.hint}</FieldDescription>}
            </Field>
          )
        })}
      </FieldGroup>
      {canEdit && (
        <div>
          <Button type="submit" disabled={save.isPending}>
            {save.isPending && <Spinner />}
            {t("保存")}
          </Button>
        </div>
      )}
    </form>
  )
}

/** 导出加密备份：口令只用于派生加密密钥，服务端不保存；忘记口令则备份无法恢复 */
function ExportBackupDialog({ onOpenChange }: { onOpenChange: (o: boolean) => void }) {
  const [passphrase, setPassphrase] = useState("")
  const [confirm, setConfirm] = useState("")
  const tooShort = passphrase !== "" && passphrase.length < 8
  const mismatch = confirm !== "" && confirm !== passphrase
  const ready = passphrase.length >= 8 && confirm === passphrase
  const exportBackup = useMutation({
    mutationFn: async () => {
      const token = tokenStore.get()
      const res = await fetch("/api/backup/export", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Requested-With": "XMLHttpRequest", ...(token ? { "X-Auth-Token": token } : {}) },
        body: JSON.stringify({ passphrase }),
      })
      if (!res.ok) throw new Error(t("服务器错误（{status}）", { status: res.status }))
      // 出错时后端返回 JSON 信封，成功时返回文件
      if ((res.headers.get("Content-Type") ?? "").includes("application/json")) {
        const json = (await res.json()) as { message?: string }
        throw new Error(json.message ?? t("导出失败"))
      }
      const name = /filename=([^;]+)/.exec(res.headers.get("Content-Disposition") ?? "")?.[1] ?? "backup.json"
      const url = URL.createObjectURL(await res.blob())
      const a = document.createElement("a")
      a.href = url
      a.download = name
      document.body.appendChild(a)
      a.click()
      a.remove()
      URL.revokeObjectURL(url)
    },
    onSuccess: () => {
      toast.success(t("备份已导出"))
      onOpenChange(false)
    },
    onError: (e) => toast.error(e instanceof Error ? e.message : t("导出失败")),
  })
  return (
    <Dialog open onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-sm">
        <DialogHeader>
          <DialogTitle>{t("导出备份")}</DialogTitle>
          <DialogDescription>{t("备份用你设置的口令加密，恢复时需要输入同一口令。口令不会保存，忘记后备份无法恢复。")}</DialogDescription>
        </DialogHeader>
        <form
          className="flex flex-col gap-4"
          onSubmit={(e) => {
            e.preventDefault()
            if (ready) exportBackup.mutate()
          }}
        >
          <Field>
            <FieldLabel htmlFor="backup-pass">{t("备份口令")}</FieldLabel>
            <Input id="backup-pass" type="password" autoComplete="new-password" value={passphrase} onChange={(e) => setPassphrase(e.target.value)} aria-invalid={tooShort} />
            <FieldDescription>{tooShort ? t("至少 8 位") : t("至少 8 位，建议使用密码管理器生成")}</FieldDescription>
          </Field>
          <Field>
            <FieldLabel htmlFor="backup-pass-confirm">{t("确认口令")}</FieldLabel>
            <Input id="backup-pass-confirm" type="password" autoComplete="new-password" value={confirm} onChange={(e) => setConfirm(e.target.value)} aria-invalid={mismatch} />
            {mismatch && <FieldDescription>{t("两次输入不一致")}</FieldDescription>}
          </Field>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
              {t("取消")}
            </Button>
            <Button type="submit" disabled={!ready || exportBackup.isPending}>
              {exportBackup.isPending ? <Spinner /> : <DownloadIcon aria-hidden="true" />}
              {t("导出")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

/** 恢复备份：加密备份需要输入口令；旧版本导出的明文备份直接恢复 */
function RestoreBackupDialog({ file, onOpenChange }: { file: File; onOpenChange: (o: boolean) => void }) {
  const [passphrase, setPassphrase] = useState("")
  const parsed = useQuery({
    queryKey: ["backup-file", file.name, file.size, file.lastModified],
    queryFn: async () => JSON.parse(await file.text()) as Record<string, unknown>,
    gcTime: 0,
    retry: false,
  })
  const encrypted = typeof parsed.data?.format === "string"
  const restore = useMutation({
    mutationFn: () => api.post<string>("/backup/import", { file: parsed.data, passphrase }),
    onSuccess: (skipped) => {
      // 后端返回被跳过的条目说明（每行一条），为空表示全部恢复
      if (skipped) toast.warning(t("恢复完成，部分条目未恢复"), { description: <span className="whitespace-pre-line">{skipped.split("\n").map(translateMessage).join("\n")}</span>, duration: 15000 })
      else toast.success(t("恢复完成"))
      onOpenChange(false)
    },
    onError: (e) => toast.error(e instanceof Error ? e.message : t("恢复失败")),
  })
  const ready = parsed.isSuccess && (!encrypted || passphrase !== "")
  return (
    <Dialog open onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-sm">
        <DialogHeader>
          <DialogTitle>{t("恢复备份")}</DialogTitle>
          <DialogDescription>{t("从「{name}」恢复，备份中的数据会追加到当前系统，已存在的记录不会重复导入。", { name: file.name })}</DialogDescription>
        </DialogHeader>
        <form
          className="flex flex-col gap-4"
          onSubmit={(e) => {
            e.preventDefault()
            if (ready) restore.mutate()
          }}
        >
          {parsed.isError ? (
            <p className="text-destructive text-sm">{t("文件不是有效的备份")}</p>
          ) : encrypted ? (
            <Field>
              <FieldLabel htmlFor="restore-pass">{t("备份口令")}</FieldLabel>
              <Input id="restore-pass" type="password" autoComplete="off" autoFocus value={passphrase} onChange={(e) => setPassphrase(e.target.value)} />
            </Field>
          ) : parsed.isSuccess ? (
            <p className="text-muted-foreground text-sm">{t("这是旧版本导出的未加密备份。")}</p>
          ) : null}
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
              {t("取消")}
            </Button>
            <Button type="submit" disabled={!ready || restore.isPending}>
              {restore.isPending ? <Spinner /> : <UploadIcon aria-hidden="true" />}
              {t("恢复")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

function BackupPanel() {
  const fileInput = useRef<HTMLInputElement>(null)
  const [pendingFile, setPendingFile] = useState<File | null>(null)
  const [exporting, setExporting] = useState(false)
  return (
    <div className="flex max-w-xl flex-col gap-4">
      <Alert variant="warning">
        <ShieldAlertIcon aria-hidden="true" />
        <AlertDescription>
          {t("备份包含资产与凭证的密码和私钥，导出时用你设置的口令加密。恢复时登录账号已存在的用户保留原数据，备份中其名下的资产、凭证归入该用户；恢复出的用户密码随机生成。")}
        </AlertDescription>
      </Alert>
      <div className="flex gap-2">
        <Button onClick={() => setExporting(true)}>
          <DownloadIcon aria-hidden="true" />
          {t("导出备份")}
        </Button>
        <Button variant="outline" onClick={() => fileInput.current?.click()}>
          <UploadIcon aria-hidden="true" />
          {t("恢复备份")}
        </Button>
        <input
          ref={fileInput}
          type="file"
          accept="application/json,.json"
          hidden
          onChange={(e) => {
            const f = e.target.files?.[0]
            if (f) setPendingFile(f)
            e.target.value = ""
          }}
        />
      </div>
      {exporting && <ExportBackupDialog onOpenChange={setExporting} />}
      {pendingFile && <RestoreBackupDialog key={`${pendingFile.name}-${pendingFile.lastModified}`} file={pendingFile} onOpenChange={(o) => !o && setPendingFile(null)} />}
    </div>
  )
}

export function SettingsPage() {
  const { user, can } = useAuth()
  const props = useQuery({ queryKey: ["properties"], queryFn: () => api.get<Record<string, unknown>>("/properties") })
  const initial = useMemo(() => (props.data ? normalize(props.data) : null), [props.data])
  // 设置页只有一个菜单项，修改权限与查看权限相同；超级管理员拥有全部菜单
  const canEdit = can("setting")
  // 备份包含明文密钥；后端菜单权限里没有 /backup，只有超级管理员（固定 ID，见 server/service/user.go SuperAdminID）能调用
  const isSuper = user?.id === SUPER_ADMIN_ID
  // 当前标签放在 ?tab= 里，顶栏的新版本提醒可以直接跳到“升级”
  const [params, setParams] = useSearchParams()
  // 录像存储（对象存储）有单独的菜单权限
  const canStorage = isSuper || can("setting-object-storage")
  const superTabs = ["backup", "license", "upgrade"]
  const requested = params.get("tab") ?? ""
  const tab = SECTIONS.some((s) => s.id === requested) || requested === "sso" || requested === "notify" || requested === "audit-forward" || (canStorage && requested === "object-storage") || (isSuper && superTabs.includes(requested)) ? requested : "rdp"

  return (
    <div className="flex flex-col gap-6">
      <PageHeader title={t("系统设置")} description={t("接入协议参数、密码与会话安全、录像、邮件与日志保留策略")} />
      {props.data?.proxySchemeMismatch === true && (
        <Alert variant="warning" data-testid="proxy-scheme-warning">
          <ShieldAlertIcon aria-hidden="true" />
          <AlertDescription>
            {t("经 HTTPS 反向代理访问，但代理不在 server.trusted-proxies 中：客户端 IP 记为代理地址，单点登录回调和通行密钥可能失败。请把代理地址加入 server.trusted-proxies，并填写外部访问地址。")}
          </AlertDescription>
        </Alert>
      )}
      <Frame>
        <FramePanel>
          {props.isLoading || !initial ? (
            <div className="flex h-40 items-center justify-center">
              <Spinner />
            </div>
          ) : (
            <Tabs value={tab} onValueChange={(v) => setParams({ tab: v }, { replace: true })} className="gap-6">
              <TabsList className="flex-wrap group-data-horizontal/tabs:h-auto *:data-[slot=tabs-trigger]:h-6.5 *:data-[slot=tabs-trigger]:flex-none justify-start">
                {SECTIONS.map((s) => (
                  <TabsTrigger key={s.id} value={s.id}>
                    {s.label}
                  </TabsTrigger>
                ))}
                <TabsTrigger value="sso">{t("登录认证")}</TabsTrigger>
                <TabsTrigger value="notify">{t("通知")}</TabsTrigger>
                <TabsTrigger value="audit-forward">{t("日志外发")}</TabsTrigger>
                {canStorage && <TabsTrigger value="object-storage">{t("录像存储")}</TabsTrigger>}
                {isSuper && <TabsTrigger value="backup">{t("备份与恢复")}</TabsTrigger>}
                {isSuper && <TabsTrigger value="license">{t("授权@@license")}</TabsTrigger>}
                {isSuper && <TabsTrigger value="upgrade">{t("升级")}</TabsTrigger>}
              </TabsList>
              {SECTIONS.map((s) => (
                <TabsContent key={s.id} value={s.id}>
                  <SectionForm key={props.dataUpdatedAt} section={s} initial={initial} canEdit={canEdit} />
                </TabsContent>
              ))}
              <TabsContent value="sso">
                <SsoPanel key={props.dataUpdatedAt} initial={initial} canEdit={canEdit} />
              </TabsContent>
              <TabsContent value="notify">
                <NotificationPanel key={props.dataUpdatedAt} initial={initial} canEdit={canEdit} />
              </TabsContent>
              <TabsContent value="audit-forward">
                <AuditForwardPanel key={props.dataUpdatedAt} initial={initial} canEdit={canEdit} />
              </TabsContent>
              {canStorage && (
                <TabsContent value="object-storage">
                  <ObjectStoragePanel canEdit={canStorage} />
                </TabsContent>
              )}
              {isSuper && (
                <TabsContent value="backup">
                  <BackupPanel />
                </TabsContent>
              )}
              {isSuper && (
                <TabsContent value="license">
                  <LicensePanel />
                </TabsContent>
              )}
              {isSuper && (
                <TabsContent value="upgrade">
                  <UpgradePanel />
                </TabsContent>
              )}
            </Tabs>
          )}
        </FramePanel>
      </Frame>
    </div>
  )
}
