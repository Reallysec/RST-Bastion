// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { useMemo, useRef, useState } from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { type ColumnDef, useTable } from "@tanstack/react-table"
import {
  ArrowUpIcon,
  DownloadIcon,
  FileIcon,
  FilePenIcon,
  FolderIcon,
  FolderPlusIcon,
  LinkIcon,
  MoreHorizontalIcon,
  PencilIcon,
  RefreshCwIcon,
  Trash2Icon,
  UploadIcon,
} from "lucide-react"
import { toast } from "sonner"

import { ConfirmDialog } from "@/components/confirm-dialog"
import { Alert, AlertDescription } from "@/components/reui/alert"
import { DataGrid, DataGridContainer, dataGridFeatures, type DataGridFeatures } from "@/components/reui/data-grid/data-grid"
import { DataGridColumnHeader } from "@/components/reui/data-grid/data-grid-column-header"
import { DataGridScrollArea } from "@/components/reui/data-grid/data-grid-scroll-area"
import { DataGridTable } from "@/components/reui/data-grid/data-grid-table"
import {
  Breadcrumb,
  BreadcrumbItem,
  BreadcrumbLink,
  BreadcrumbList,
  BreadcrumbPage,
  BreadcrumbSeparator,
} from "@/components/ui/breadcrumb"
import { Button } from "@/components/ui/button"
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import { Field, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { Spinner } from "@/components/ui/spinner"
import { Textarea } from "@/components/ui/textarea"
import { api, ApiError, orgHeader, tokenStore, withOrg } from "@/lib/api"
import { dataGridZh } from "@/lib/data-grid-i18n"
import { t } from "@/lib/i18n"

export type FileEntry = {
  name: string
  path: string
  isDir: boolean
  isLink: boolean
  mode: string
  size: number
  modTime: string
}

export type FilePermissions = {
  upload: boolean
  download: boolean
  delete: boolean
  rename: boolean
  edit: boolean
  mkdir: boolean
}

/** 在线编辑的文件大小上限 */
const EDIT_LIMIT = 1024 * 1024

export function formatSize(bytes: number) {
  if (bytes < 0) return "—"
  const units = ["B", "KB", "MB", "GB", "TB"]
  let v = bytes
  let i = 0
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024
    i++
  }
  return `${i === 0 ? v : v.toFixed(1)} ${units[i]}`
}

const join = (dir: string, name: string) => `${dir.replace(/\/+$/, "")}/${name}`
const parentOf = (p: string) => {
  const s = p.replace(/\/+$/, "")
  const i = s.lastIndexOf("/")
  return i <= 0 ? "/" : s.slice(0, i)
}
const errMsg = (e: unknown, fallback: string) => (e instanceof Error ? e.message : fallback)

/** 浏览器原生下载（流式、不占内存）无法带请求头，靠服务端下发的 HttpOnly Cookie 认证，令牌不进 URL */
function downloadFile(base: string, f: FileEntry) {
  const params = new URLSearchParams({ file: f.path })
  const a = document.createElement("a")
  a.href = withOrg(`/api${base}/download?${params}`)
  a.download = f.name
  document.body.appendChild(a)
  a.click()
  a.remove()
}

type Upload = { id: number; name: string; percent: number; error?: string }

/** multipart 上传：用 XHR 拿到上传进度。SSH 会话的响应体前面是进度流，最后一段才是 JSON。 */
function uploadFile(url: string, file: File, onProgress: (percent: number) => void) {
  return new Promise<void>((resolve, reject) => {
    const xhr = new XMLHttpRequest()
    xhr.open("POST", url)
    const token = tokenStore.get()
    if (token) xhr.setRequestHeader("X-Auth-Token", token)
    for (const [k, v] of Object.entries(orgHeader())) xhr.setRequestHeader(k, v)
    xhr.upload.onprogress = (e) => e.lengthComputable && onProgress(Math.min(99, Math.round((e.loaded / e.total) * 100)))
    xhr.onerror = () => reject(new Error(t("网络错误")))
    xhr.onload = () => {
      if (xhr.status !== 200) return reject(new Error(t("服务器错误（{status}）", { status: xhr.status })))
      const text = xhr.responseText
      const at = text.lastIndexOf('{"code"')
      try {
        const json = JSON.parse(at >= 0 ? text.slice(at) : text) as { code: number; message: string }
        if (json.code === 1) resolve()
        else reject(new ApiError(json.code, json.message))
      } catch {
        reject(new Error(t("无法解析服务器响应")))
      }
    }
    const form = new FormData()
    form.append("file", file)
    xhr.send(form)
  })
}

function PromptDialog({
  open,
  title,
  label,
  initial,
  pending,
  onOpenChange,
  onSubmit,
}: {
  open: boolean
  title: string
  label: string
  initial: string
  pending?: boolean
  onOpenChange: (o: boolean) => void
  onSubmit: (value: string) => void
}) {
  const [value, setValue] = useState(initial)
  const valid = value.trim() !== "" && !value.includes("/")
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-sm">
        <form
          className="contents"
          onSubmit={(e) => {
            e.preventDefault()
            if (valid) onSubmit(value.trim())
          }}
        >
          <DialogHeader>
            <DialogTitle>{title}</DialogTitle>
            <DialogDescription className="sr-only">{label}</DialogDescription>
          </DialogHeader>
          <Field>
            <FieldLabel htmlFor="file-prompt">{label}</FieldLabel>
            <Input id="file-prompt" autoFocus value={value} onChange={(e) => setValue(e.target.value)} />
          </Field>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
              {t("取消")}
            </Button>
            <Button type="submit" disabled={!valid || pending}>
              {pending && <Spinner />}
              {t("确定")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  )
}

/** 每次打开按文件重新挂载（key=路径），编辑中的内容不会串到下一个文件 */
function EditDialog({ base, file, onOpenChange }: { base: string; file: FileEntry; onOpenChange: (o: boolean) => void }) {
  const [content, setContent] = useState<string | null>(null)
  const load = useQuery({
    queryKey: ["file-content", base, file.path],
    gcTime: 0,
    queryFn: async () => {
      const token = tokenStore.get()
      const res = await fetch(`/api${base}/download?file=${encodeURIComponent(file.path)}`, {
        headers: { ...orgHeader(), ...(token ? { "X-Auth-Token": token } : {}) },
      })
      const text = await res.text()
      // 非 200（例如反向代理的 502 页面）一律报错：当成文件内容显示后保存会覆盖原文件
      if (!res.ok) throw new Error(t("读取失败（HTTP {status}）", { status: res.status }))
      // 后端出错时返回 200 + JSON 信封
      if (text.startsWith('{"code"')) {
        try {
          const j = JSON.parse(text) as { code: number; message: string }
          if (j.code !== 1) throw new Error(j.message)
        } catch (e) {
          if (e instanceof SyntaxError) return text
          throw e
        }
      }
      return text
    },
  })
  const value = content ?? load.data ?? ""
  const save = useMutation({
    mutationFn: () => api.form(`${base}/edit`, { file: file.path, fileContent: value }),
    onSuccess: () => {
      toast.success(t("已保存"))
      onOpenChange(false)
    },
    onError: (e) => toast.error(errMsg(e, t("保存失败"))),
  })

  return (
    <Dialog open onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-3xl">
        <DialogHeader>
          <DialogTitle className="truncate font-mono text-sm">{file.path}</DialogTitle>
          <DialogDescription>{t("保存会覆盖原文件，换行统一为 LF。")}</DialogDescription>
        </DialogHeader>
        {load.data === undefined && !load.error ? (
          <div className="flex h-96 items-center justify-center">
            <Spinner />
          </div>
        ) : load.error ? (
          <Alert variant="destructive">
            <AlertDescription>{errMsg(load.error, t("读取失败"))}</AlertDescription>
          </Alert>
        ) : (
          <Textarea
            aria-label={t("文件内容")}
            spellCheck={false}
            className="h-[60svh] resize-none font-mono text-xs leading-relaxed"
            value={value}
            onChange={(e) => setContent(e.target.value)}
          />
        )}
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            {t("取消")}
          </Button>
          <Button disabled={save.isPending || load.data === undefined} onClick={() => save.mutate()}>
            {save.isPending && <Spinner />}
            {t("保存")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

type Prompt = { kind: "mkdir" } | { kind: "rename"; file: FileEntry }

/**
 * 文件浏览器：同时用于磁盘空间（/storages/:id）与会话文件系统（/sessions/:id，SSH 走 SFTP，RDP 走映射盘）。
 * 接口参数沿用旧版：ls/rm/edit 为表单字段，mkdir/rename/upload/download 为查询参数。
 */
export function FileBrowser({
  base,
  permissions,
  initialDir = "/",
  onChange,
}: {
  base: string
  permissions: FilePermissions
  initialDir?: string
  /** 文件有增删改后回调（如刷新空间使用量） */
  onChange?: () => void
}) {
  const queryClient = useQueryClient()
  const [dir, setDir] = useState(initialDir)
  const [prompt, setPrompt] = useState<Prompt | null>(null)
  const [pendingDelete, setPendingDelete] = useState<FileEntry | null>(null)
  const [editing, setEditing] = useState<FileEntry | null>(null)
  const [uploads, setUploads] = useState<Upload[]>([])
  const fileInput = useRef<HTMLInputElement>(null)
  const uploadSeq = useRef(0)

  const listKey = ["files", base, dir]
  const list = useQuery({
    queryKey: listKey,
    queryFn: () => api.form<FileEntry[] | null>(`${base}/ls`, { dir }),
  })
  const files = useMemo(
    () =>
      [...(list.data ?? [])].sort((a, b) => (a.isDir === b.isDir ? a.name.localeCompare(b.name) : a.isDir ? -1 : 1)),
    [list.data]
  )
  const refresh = () => {
    void queryClient.invalidateQueries({ queryKey: ["files", base] })
    onChange?.()
  }

  const action = useMutation({
    mutationFn: (fn: () => Promise<unknown>) => fn(),
    onSuccess: () => {
      setPrompt(null)
      setPendingDelete(null)
      refresh()
    },
    onError: (e) => toast.error(errMsg(e, t("操作失败"))),
  })

  const startUpload = (list: FileList | null) => {
    if (!list?.length) return
    const target = dir
    for (const file of Array.from(list)) {
      const id = ++uploadSeq.current
      setUploads((u) => [...u, { id, name: file.name, percent: 0 }])
      const patch = (p: Partial<Upload>) => setUploads((u) => u.map((x) => (x.id === id ? { ...x, ...p } : x)))
      uploadFile(`/api${base}/upload?dir=${encodeURIComponent(target)}`, file, (percent) => patch({ percent }))
        .then(() => {
          setUploads((u) => u.filter((x) => x.id !== id))
          toast.success(t("{name} 上传完成", { name: file.name }))
          refresh()
        })
        .catch((e: unknown) => patch({ error: errMsg(e, t("上传失败")) }))
    }
  }

  const columns = useMemo<ColumnDef<DataGridFeatures, FileEntry>[]>(
    () => [
      {
        accessorKey: "name",
        id: "name",
        header: ({ column }) => <DataGridColumnHeader column={column} title={t("名称")} />,
        cell: ({ row }) => {
          const f = row.original
          const Icon = f.isDir ? FolderIcon : f.isLink ? LinkIcon : FileIcon
          return f.isDir ? (
            <button
              type="button"
              className="hover:text-primary flex min-w-0 items-center gap-2 text-left font-medium transition-colors"
              onClick={() => setDir(f.path)}
            >
              <Icon className="text-primary size-4 shrink-0" aria-hidden="true" />
              <span className="truncate">{f.name}</span>
            </button>
          ) : (
            <span className="flex min-w-0 items-center gap-2">
              <Icon className="text-muted-foreground size-4 shrink-0" aria-hidden="true" />
              <span className="truncate">{f.name}</span>
            </span>
          )
        },
        size: 320,
      },
      {
        accessorKey: "size",
        id: "size",
        header: ({ column }) => <DataGridColumnHeader column={column} title={t("大小")} />,
        cell: ({ row }) => (
          <span className="text-muted-foreground text-xs tabular-nums">{row.original.isDir ? "—" : formatSize(row.original.size)}</span>
        ),
        size: 100,
      },
      {
        accessorKey: "mode",
        id: "mode",
        header: t("权限"),
        cell: ({ row }) => <span className="text-muted-foreground font-mono text-xs">{row.original.mode}</span>,
        enableSorting: false,
        size: 110,
      },
      {
        accessorKey: "modTime",
        id: "modTime",
        header: ({ column }) => <DataGridColumnHeader column={column} title={t("修改时间")} />,
        cell: ({ row }) => <span className="text-muted-foreground text-xs tabular-nums">{row.original.modTime}</span>,
        size: 160,
      },
      {
        id: "actions",
        header: () => <span className="sr-only">{t("操作")}</span>,
        cell: ({ row }) => {
          const f = row.original
          const canEdit = permissions.edit && !f.isDir && f.size <= EDIT_LIMIT
          const canDownload = permissions.download && !f.isDir
          if (!canEdit && !canDownload && !permissions.rename && !permissions.delete) return null
          return (
            <div className="flex justify-end">
              <DropdownMenu>
                <DropdownMenuTrigger asChild>
                  <Button size="icon-sm" variant="ghost" aria-label={t("{name} 的更多操作", { name: f.name })}>
                    <MoreHorizontalIcon aria-hidden="true" />
                  </Button>
                </DropdownMenuTrigger>
                <DropdownMenuContent align="end">
                  {canDownload && (
                    <DropdownMenuItem onSelect={() => downloadFile(base, f)}>
                      <DownloadIcon aria-hidden="true" />
                      {t("下载")}
                    </DropdownMenuItem>
                  )}
                  {canEdit && (
                    <DropdownMenuItem onSelect={() => setEditing(f)}>
                      <FilePenIcon aria-hidden="true" />
                      {t("编辑")}
                    </DropdownMenuItem>
                  )}
                  {permissions.rename && (
                    <DropdownMenuItem onSelect={() => setPrompt({ kind: "rename", file: f })}>
                      <PencilIcon aria-hidden="true" />
                      {t("重命名")}
                    </DropdownMenuItem>
                  )}
                  {permissions.delete && (
                    <>
                      <DropdownMenuSeparator />
                      <DropdownMenuItem variant="destructive" onSelect={() => setPendingDelete(f)}>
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
        size: 50,
      },
    ],
    [base, permissions]
  )

  const table = useTable({
    features: dataGridFeatures,
    columns,
    data: files,
    getRowId: (f: FileEntry) => f.path,
    state: { pagination: { pageIndex: 0, pageSize: Math.max(files.length, 1) } },
  })

  const segments = dir.split("/").filter(Boolean)

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-3">
      <div className="flex flex-wrap items-center gap-2">
        <Button size="icon-sm" variant="outline" aria-label={t("上一级")} disabled={dir === "/"} onClick={() => setDir(parentOf(dir))}>
          <ArrowUpIcon aria-hidden="true" />
        </Button>
        <Breadcrumb className="min-w-0 flex-1">
          <BreadcrumbList className="flex-nowrap overflow-x-auto font-mono text-xs">
            <BreadcrumbItem>
              {segments.length === 0 ? (
                <BreadcrumbPage>/</BreadcrumbPage>
              ) : (
                <BreadcrumbLink asChild>
                  <button type="button" onClick={() => setDir("/")}>
                    /
                  </button>
                </BreadcrumbLink>
              )}
            </BreadcrumbItem>
            {segments.map((s, i) => {
              const path = `/${segments.slice(0, i + 1).join("/")}`
              const last = i === segments.length - 1
              return (
                <span key={path} className="contents">
                  {i > 0 && <BreadcrumbSeparator />}
                  <BreadcrumbItem>
                    {last ? (
                      <BreadcrumbPage>{s}</BreadcrumbPage>
                    ) : (
                      <BreadcrumbLink asChild>
                        <button type="button" onClick={() => setDir(path)}>
                          {s}
                        </button>
                      </BreadcrumbLink>
                    )}
                  </BreadcrumbItem>
                </span>
              )
            })}
          </BreadcrumbList>
        </Breadcrumb>
        <Button size="icon-sm" variant="outline" aria-label={t("刷新")} onClick={() => void list.refetch()}>
          <RefreshCwIcon className={list.isFetching ? "animate-spin" : undefined} aria-hidden="true" />
        </Button>
        {permissions.mkdir && (
          <Button size="sm" variant="outline" onClick={() => setPrompt({ kind: "mkdir" })}>
            <FolderPlusIcon aria-hidden="true" />
            {t("新建文件夹")}
          </Button>
        )}
        {permissions.upload && (
          <>
            <Button size="sm" onClick={() => fileInput.current?.click()}>
              <UploadIcon aria-hidden="true" />
              {t("上传")}
            </Button>
            <input
              ref={fileInput}
              type="file"
              multiple
              hidden
              onChange={(e) => {
                startUpload(e.target.files)
                e.target.value = ""
              }}
            />
          </>
        )}
      </div>

      {uploads.length > 0 && (
        <ul className="flex flex-col gap-1.5 rounded-lg border p-2 text-xs">
          {uploads.map((u) => (
            <li key={u.id} className="flex items-center gap-2">
              <span className="min-w-0 flex-1 truncate">{u.name}</span>
              {u.error ? (
                <>
                  <span className="text-destructive">{u.error}</span>
                  <Button size="xs" variant="ghost" onClick={() => setUploads((x) => x.filter((y) => y.id !== u.id))}>
                    {t("关闭")}
                  </Button>
                </>
              ) : (
                <>
                  <div className="bg-muted h-1.5 w-32 overflow-hidden rounded-full" role="progressbar" aria-valuenow={u.percent} aria-label={t("{name} 上传进度", { name: u.name })}>
                    <div className="bg-primary h-full transition-[width] duration-200" style={{ width: `${u.percent}%` }} />
                  </div>
                  <span className="text-muted-foreground w-9 text-right tabular-nums">{u.percent}%</span>
                </>
              )}
            </li>
          ))}
        </ul>
      )}

      {list.error ? (
        <Alert variant="destructive">
          <AlertDescription>{errMsg(list.error, t("读取目录失败"))}</AlertDescription>
        </Alert>
      ) : (
        <DataGrid
          table={table}
          recordCount={files.length}
          isLoading={list.isLoading}
          emptyMessage={t("空文件夹")}
          i18n={dataGridZh}
          tableLayout={{ headerSticky: true }}
        >
          <DataGridContainer className="min-h-0 flex-1">
            <DataGridScrollArea>
              <DataGridTable />
            </DataGridScrollArea>
          </DataGridContainer>
        </DataGrid>
      )}

      {prompt && (
        <PromptDialog
          open
          title={prompt.kind === "mkdir" ? t("新建文件夹") : t("重命名")}
          label={prompt.kind === "mkdir" ? t("文件夹名称") : t("新名称")}
          initial={prompt.kind === "rename" ? prompt.file.name : ""}
          pending={action.isPending}
          onOpenChange={(o) => !o && setPrompt(null)}
          onSubmit={(name) =>
            action.mutate(() =>
              prompt.kind === "mkdir"
                ? api.post(`${base}/mkdir?${new URLSearchParams({ dir: join(dir, name) })}`)
                : api.post(
                    `${base}/rename?${new URLSearchParams({ oldName: prompt.file.path, newName: join(parentOf(prompt.file.path), name) })}`
                  )
            )
          }
        />
      )}
      <ConfirmDialog
        open={pendingDelete !== null}
        onOpenChange={(o) => !o && setPendingDelete(null)}
        title={pendingDelete?.isDir ? t("删除文件夹") : t("删除文件")}
        description={
          pendingDelete?.isDir
            ? t("确定删除「{name}」？文件夹内的所有内容都会被删除，此操作不可恢复。", { name: pendingDelete?.name ?? "" })
            : t("确定删除「{name}」？此操作不可恢复。", { name: pendingDelete?.name ?? "" })
        }
        confirmText={t("删除")}
        pending={action.isPending}
        onConfirm={() => pendingDelete && action.mutate(() => api.form(`${base}/rm`, { file: pendingDelete.path }))}
      />
      {editing && <EditDialog key={editing.path} base={base} file={editing} onOpenChange={(o) => !o && setEditing(null)} />}
    </div>
  )
}
