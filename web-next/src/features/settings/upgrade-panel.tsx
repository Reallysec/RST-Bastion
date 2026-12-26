// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { useRef, useState, type ReactNode } from "react"
import { locale, t, translateMessage } from "@/lib/i18n"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { CheckIcon, ChevronRightIcon, DownloadIcon, ExternalLinkIcon, MinusIcon, RefreshCwIcon, RotateCwIcon, UploadIcon, XIcon } from "lucide-react"
import { toast } from "sonner"

import { ConfirmDialog } from "@/components/confirm-dialog"
import { ReleaseNotes, UpgradeWarnings, type ReleaseNote } from "@/components/release-notes"
import { Alert, AlertDescription, AlertTitle } from "@/components/reui/alert"
import { Badge } from "@/components/reui/badge"
import { Button } from "@/components/ui/button"
import { Field, FieldDescription, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { Separator } from "@/components/ui/separator"
import { Spinner } from "@/components/ui/spinner"
import { brand } from "@/config/brand"
import { ApiError, api, tokenStore, type ApiEnvelope } from "@/lib/api"
import { cn } from "cn"

// 与后端 server/api/upgrade.go、server/upgrade/protocol.go 一致（Job 及其步骤沿用协议里的 snake_case）
type StepKey = "verify" | "download" | "load" | "backup" | "switch" | "health" | "rollback"
type StepState = "pending" | "running" | "done" | "failed" | "skipped"
type JobState = "running" | "succeeded" | "failed" | "rolled_back" | "rollback_failed" | "interrupted"

type UpgradeJob = {
  id: string
  source: "online" | "offline"
  from: string
  to: string
  requested_by: string
  state: JobState
  steps: { key: StepKey; state: StepState; detail?: string }[]
  error?: string
  backup?: string
  started_at: string
}

type UpgradeLog = {
  id: string
  action: "check" | "upload" | "start"
  source: string
  fromVersion: string
  toVersion: string
  result: string
  detail: string
  username: string
  clientIp: string
  created: string
}

type UpgradeRecord = {
  id: string
  from: string
  to: string
  result: JobState
  source: "online" | "offline" | "cli"
  username: string
  reason?: string
  created: string
  notes: ReleaseNote[]
}

type UpgradeStatus = {
  current: string
  check: {
    enabled: boolean
    latest?: string
    updateAvailable: boolean
    publishedAt?: string
    downloadUrl?: string
    minUpgradeFrom?: string
    directUpgrade: boolean
    checkedAt?: string
    error?: string
    errorCode?: string
    releaseNotes?: ReleaseNote[]
  }
  configured: boolean
  updater: { available: boolean; version: string; heartbeatAt: string } | null
  job: UpgradeJob | null
  pending: boolean
  upload: { version: string; arch: string; size: number; uploadedAt: string; uploadedBy: string; notes?: ReleaseNote[] } | null
  logs?: UpgradeLog[]
  history?: UpgradeRecord[]
  versions?: ReleaseNote[]
}

const STEP: Record<StepKey, string> = {
  verify: t("校验签名"),
  download: t("下载镜像"),
  load: t("导入镜像"),
  backup: t("备份数据库"),
  switch: t("切换版本"),
  health: t("健康检查"),
  rollback: t("回滚"),
}

const STEP_STATE: Record<StepState, string> = { pending: t("未开始"), running: t("进行中"), done: t("已完成"), failed: t("失败"), skipped: t("已跳过") }

const JOB_STATE: Record<JobState, { label: string; variant: "info-light" | "success-light" | "destructive-light" | "warning-light" }> = {
  running: { label: t("升级中"), variant: "info-light" },
  succeeded: { label: t("升级成功"), variant: "success-light" },
  failed: { label: t("升级失败"), variant: "destructive-light" },
  rolled_back: { label: t("已回滚"), variant: "warning-light" },
  rollback_failed: { label: t("回滚失败"), variant: "destructive-light" },
  interrupted: { label: t("已中断"), variant: "warning-light" },
}

const CHECK_ERROR: Record<string, string> = {
  no_keys: t("此版本未内置发布公钥，无法校验新版本信息。"),
  signature_invalid: t("版本信息签名无效，已忽略（可能被篡改或下载不完整）。"),
  manifest_invalid: t("版本信息格式无效，已忽略。"),
  fetch_failed: t("无法连接发布站，请检查网络或代理（HTTPS_PROXY）。"),
  dev_build: t("开发版本不检查更新。"),
  bad_url: t("检查地址（UPDATE_URL）不是有效的 http(s) 地址。"),
}

const ACTION: Record<UpgradeLog["action"], string> = { check: t("检查更新"), upload: t("上传离线包"), start: t("发起升级") }

const SOURCE: Record<UpgradeRecord["source"], string> = { online: t("在线"), offline: t("离线包"), cli: t("命令行") }

const fmt = (s?: string) => (s ? new Date(s).toLocaleString(locale, { dateStyle: "medium", timeStyle: "short" }) : "—")
const mib = (n: number) => `${(n / (1 << 20)).toFixed(1)} MB`

/** 任务进行中（含等待升级助手取走请求） */
const active = (s?: UpgradeStatus) => !!s && (s.pending || s.job?.state === "running")
/** 页面首次拿到的服务端版本：升级成功后提示刷新页面加载新控制台 */
let pageVersion: string | undefined

function useUpgradeStatus() {
  const q = useQuery({
    queryKey: ["upgrade"],
    queryFn: () => api.get<UpgradeStatus>("/upgrade"),
    // 升级期间每 2 秒刷新；切换版本时服务会重启，请求失败是正常的，保留上次结果继续轮询
    refetchInterval: (query) => (active(query.state.data) ? 2000 : 30_000),
    retry: false,
  })
  if (q.data) pageVersion ??= q.data.current
  return q
}

// 上传可能有几百 MB：用 XHR 才能拿到进度
function uploadPackage(pkg: File, sig: File, onProgress: (p: number) => void) {
  return new Promise<UpgradeStatus>((resolve, reject) => {
    const form = new FormData()
    form.append("signature", sig)
    form.append("package", pkg)
    const xhr = new XMLHttpRequest()
    xhr.open("POST", "/api/upgrade/package")
    xhr.setRequestHeader("X-Requested-With", "XMLHttpRequest")
    const token = tokenStore.get()
    if (token) xhr.setRequestHeader("X-Auth-Token", token)
    xhr.upload.onprogress = (e) => e.lengthComputable && onProgress(e.loaded / e.total)
    xhr.onerror = () => reject(new ApiError(-1, t("上传中断，请检查网络后重试")))
    xhr.onload = () => {
      try {
        const body = JSON.parse(xhr.responseText) as ApiEnvelope<UpgradeStatus>
        if (body.code === 1) resolve(body.data)
        else reject(new ApiError(body.code, body.message))
      } catch {
        reject(new ApiError(xhr.status, t("服务器错误（{status}）", { status: xhr.status })))
      }
    }
    xhr.send(form)
  })
}

function StartButton({ source, current, version, notes, disabled }: { source: "online" | "offline"; current: string; version: string; notes?: ReleaseNote[]; disabled?: boolean }) {
  const queryClient = useQueryClient()
  const [open, setOpen] = useState(false)
  const start = useMutation({
    mutationFn: () => api.post<UpgradeStatus>("/upgrade", { source, version }),
    onSuccess: (s) => {
      queryClient.setQueryData(["upgrade"], s)
      setOpen(false)
      toast.success(t("升级已开始，进度见下方"))
    },
    onError: (e) => toast.error(e instanceof Error ? e.message : t("发起升级失败")),
  })
  return (
    <>
      <Button size="sm" disabled={disabled || start.isPending} onClick={() => setOpen(true)}>
        {t("升级到 {version}", { version })}
      </Button>
      <ConfirmDialog
        open={open}
        onOpenChange={setOpen}
        title={t("从 {from} 更新到 {to}", { from: current, to: version })}
        description={t("升级期间服务会停止约 1 分钟，正在进行的会话会断开，所有用户需要重新登录（登录令牌只保存在内存中）。升级前会自动备份数据库；新版本没有正常启动时会自动回滚并恢复数据。重新登录后可在本页查看升级结果。")}
        confirmText={t("开始升级")}
        destructive={false}
        pending={start.isPending}
        onConfirm={() => start.mutate()}
      >
        <div className="max-h-[40vh] overflow-y-auto empty:hidden">
          <UpgradeWarnings notes={notes ?? []} />
        </div>
      </ConfirmDialog>
    </>
  )
}

function StepIcon({ state }: { state: StepState }) {
  const base = "flex size-5 shrink-0 items-center justify-center rounded-full border"
  switch (state) {
    case "done":
      return (
        <span className={cn(base, "border-primary bg-primary text-primary-foreground")}>
          <CheckIcon className="size-3" strokeWidth={3} aria-hidden="true" />
        </span>
      )
    case "failed":
      return (
        <span className={cn(base, "border-destructive bg-destructive text-white")}>
          <XIcon className="size-3" strokeWidth={3} aria-hidden="true" />
        </span>
      )
    case "running":
      return (
        <span className={cn(base, "border-primary")}>
          <Spinner className="size-3 text-primary" />
        </span>
      )
    case "skipped":
      return (
        <span className={cn(base, "text-muted-foreground")}>
          <MinusIcon className="size-3" strokeWidth={3} aria-hidden="true" />
        </span>
      )
    default:
      return <span className={cn(base, "border-dashed")} />
  }
}

const HINT: Partial<Record<JobState, (j: UpgradeJob) => string>> = {
  succeeded: (j) => t("已升级到 {version}。", { version: j.to }),
  failed: () => t("升级在切换版本之前失败，系统和数据都没有变化。"),
  rolled_back: (j) => t("新版本没有正常运行，已自动回滚到 {version}，数据已恢复到升级前的备份。", { version: j.from }),
  rollback_failed: () => t("自动回滚失败，需要人工处理：请按部署手册（docs/DEPLOY.md）“手动恢复”一节操作。"),
  interrupted: () => t("升级助手在升级过程中被中断（主机重启或服务停止），请检查当前运行的版本。"),
}

function Progress({ status, restarting }: { status: UpgradeStatus; restarting: boolean }) {
  const job = status.job
  if (status.pending && job?.state !== "running") {
    return (
      <p className="flex items-center gap-2 text-sm text-muted-foreground">
        <Spinner />
        {t("等待升级助手开始…")}
      </p>
    )
  }
  if (!job) return null
  const st = JOB_STATE[job.state]
  const hint = HINT[job.state]?.(job)
  const needsReload = job.state === "succeeded" && status.current === job.to && pageVersion !== undefined && pageVersion !== status.current
  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 text-sm font-medium tabular-nums">
          {job.from || "?"} → {job.to}
          <Badge variant={st.variant}>{st.label}</Badge>
        </div>
        <span className="text-xs text-muted-foreground">
          {t("{user} 于 {time} 发起（{source}）", { user: job.requested_by, time: fmt(job.started_at), source: job.source === "offline" ? t("离线包") : t("在线") })}
        </span>
      </div>
      <ol className="flex flex-col gap-3" aria-label={t("升级步骤")}>
        {job.steps.map((s) => (
          <li key={s.key} className="flex gap-3">
            <StepIcon state={s.state} />
            <div className="flex min-w-0 flex-col gap-0.5">
              <span className={cn("text-sm", (s.state === "pending" || s.state === "skipped") && "text-muted-foreground")}>
                {STEP[s.key] ?? s.key}
                <span className="sr-only">（{STEP_STATE[s.state] ?? s.state}）</span>
              </span>
              {s.detail && <span className="text-xs break-words text-muted-foreground">{translateMessage(s.detail)}</span>}
            </div>
          </li>
        ))}
      </ol>
      {restarting && job.state === "running" && (
        <p className="flex items-center gap-2 text-xs text-muted-foreground">
          <Spinner className="size-3" />
          {t("服务正在重启，页面会自动刷新进度…")}
        </p>
      )}
      {hint && (
        <Alert variant={job.state === "succeeded" ? "success" : job.state === "failed" ? "default" : "warning"}>
          <AlertTitle>{st.label}</AlertTitle>
          <AlertDescription>
            <p>{hint}</p>
            {job.error && job.state !== "succeeded" && <p className="font-mono text-xs break-all">{translateMessage(job.error)}</p>}
            {job.backup && job.state !== "succeeded" && <p className="text-xs">{t("数据库备份：安装目录下 backups/{file}", { file: job.backup })}</p>}
          </AlertDescription>
        </Alert>
      )}
      {needsReload && (
        <Button className="w-fit" variant="outline" onClick={() => window.location.reload()}>
          <RotateCwIcon aria-hidden="true" />
          {t("刷新页面以加载新版本")}
        </Button>
      )}
    </div>
  )
}

function OfflineUpload({ disabled }: { disabled: boolean }) {
  const queryClient = useQueryClient()
  const pkgInput = useRef<HTMLInputElement>(null)
  const sigInput = useRef<HTMLInputElement>(null)
  const [pkg, setPkg] = useState<File | null>(null)
  const [sig, setSig] = useState<File | null>(null)
  const [progress, setProgress] = useState(0)
  const upload = useMutation({
    mutationFn: () => uploadPackage(pkg!, sig!, setProgress),
    onMutate: () => setProgress(0),
    onSuccess: (s) => {
      queryClient.setQueryData(["upgrade"], s)
      toast.success(t("离线包签名有效，已就绪"))
      setPkg(null)
      setSig(null)
      if (pkgInput.current) pkgInput.current.value = ""
      if (sigInput.current) sigInput.current.value = ""
    },
    onError: (e) => toast.error(e instanceof Error ? e.message : t("上传失败")),
  })
  const busy = disabled || upload.isPending
  const pct = Math.round(progress * 100)
  return (
    <div className="flex flex-col gap-3">
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <Field>
          <FieldLabel htmlFor="upgrade-package">{t("离线升级包（.tar.gz）")}</FieldLabel>
          <Input id="upgrade-package" ref={pkgInput} type="file" accept=".gz,.tgz,application/gzip" disabled={busy} onChange={(e) => setPkg(e.target.files?.[0] ?? null)} />
        </Field>
        <Field>
          <FieldLabel htmlFor="upgrade-signature">{t("签名文件（.tar.gz.sig）")}</FieldLabel>
          <Input id="upgrade-signature" ref={sigInput} type="file" accept=".sig" disabled={busy} onChange={(e) => setSig(e.target.files?.[0] ?? null)} />
        </Field>
      </div>
      <div className="flex flex-wrap items-center gap-3">
        <Button size="sm" variant="outline" disabled={busy || !pkg || !sig} onClick={() => upload.mutate()}>
          {upload.isPending ? <Spinner /> : <UploadIcon aria-hidden="true" />}
          {upload.isPending ? t("上传中 {pct}%", { pct }) : t("上传并校验")}
        </Button>
        {upload.isPending && (
          <div className="h-1.5 max-w-48 flex-1 overflow-hidden rounded-full bg-muted" role="progressbar" aria-label={t("上传进度")} aria-valuenow={pct} aria-valuemin={0} aria-valuemax={100}>
            <div className="h-full bg-primary" style={{ width: `${pct}%` }} />
          </div>
        )}
      </div>
    </div>
  )
}

function NotesBox({ notes }: { notes?: ReleaseNote[] }) {
  return (
    <div className="max-h-80 overflow-y-auto rounded-md border p-3" tabIndex={0} role="region" aria-label={t("更新内容")}>
      <ReleaseNotes notes={notes} />
    </div>
  )
}

function DetailsSummary({ children }: { children: ReactNode }) {
  return (
    <summary className="flex cursor-pointer list-none flex-wrap items-center gap-x-3 gap-y-1 rounded-sm py-2 text-sm font-medium outline-none focus-visible:ring-2 focus-visible:ring-ring [&::-webkit-details-marker]:hidden">
      <ChevronRightIcon className="size-4 shrink-0 text-muted-foreground transition-transform group-open:rotate-90" aria-hidden="true" />
      {children}
    </summary>
  )
}

/** 最近三次更新；还没有更新过时显示当前及之前共三个版本的说明 */
function UpdateHistory({ status: s }: { status: UpgradeStatus }) {
  if (!s.history?.length && !s.versions?.length) return null
  return (
    <>
      <Separator />
      <section className="flex flex-col gap-1" aria-labelledby="upgrade-history">
        <h4 id="upgrade-history" className="text-sm font-medium">
          {t("更新记录")}
        </h4>
        <div className="flex flex-col divide-y">
          {s.history?.length
            ? s.history.map((h, i) => (
                <details key={h.id} className="group" open={i === 0}>
                  <DetailsSummary>
                    <span className="tabular-nums">
                      {h.from} → {h.to}
                    </span>
                    <Badge variant={JOB_STATE[h.result]?.variant ?? "warning-light"}>{h.result === "succeeded" ? t("成功") : h.result === "failed" ? t("失败") : (JOB_STATE[h.result]?.label ?? h.result)}</Badge>
                    <span className="ms-auto text-xs font-normal text-muted-foreground tabular-nums">{h.created}</span>
                  </DetailsSummary>
                  <div className="flex flex-col gap-3 ps-7 pb-4">
                    <p className="text-xs text-muted-foreground">{[h.username, SOURCE[h.source] ?? h.source].filter(Boolean).join(" · ")}</p>
                    {h.result !== "succeeded" && (
                      <Alert variant="warning" role="note">
                        {(h.result === "failed" || h.result === "rolled_back") && <AlertTitle>{t("当前仍是 {version}", { version: h.from })}</AlertTitle>}
                        {h.reason && <AlertDescription className="font-mono text-xs break-all">{translateMessage(h.reason)}</AlertDescription>}
                      </Alert>
                    )}
                    <ReleaseNotes notes={h.notes} />
                  </div>
                </details>
              ))
            : s.versions?.map((n, i) => (
                <details key={n.version} className="group" open={i === 0}>
                  <DetailsSummary>
                    <span className="tabular-nums">{n.version}</span>
                  </DetailsSummary>
                  <div className="ps-7 pb-4">
                    <ReleaseNotes notes={[n]} showVersion={false} />
                  </div>
                </details>
              ))}
        </div>
        <Button size="sm" variant="outline" className="mt-2 w-fit" asChild>
          <a href={brand.releasesUrl} target="_blank" rel="noopener noreferrer">
            <ExternalLinkIcon aria-hidden="true" />
            {t("查看全部版本")}
            <span className="sr-only">{t("（在新标签页打开）")}</span>
          </a>
        </Button>
      </section>
    </>
  )
}

export function UpgradePanel() {
  const queryClient = useQueryClient()
  const status = useUpgradeStatus()
  const check = useMutation({
    mutationFn: () => api.post<UpgradeStatus>("/upgrade/check"),
    onSuccess: (s) => {
      queryClient.setQueryData(["upgrade"], s)
      queryClient.invalidateQueries({ queryKey: ["upgrade-notice"] })
      if (s.check.error) toast.warning(t("检查未成功，详见页面提示"))
      else toast.success(s.check.updateAvailable ? t("发现新版本 {version}", { version: s.check.latest ?? "" }) : t("已是最新版本"))
    },
    onError: (e) => toast.error(e instanceof Error ? e.message : t("检查失败")),
  })
  const discard = useMutation({
    mutationFn: () => api.del<UpgradeStatus>("/upgrade/package"),
    onSuccess: (s) => queryClient.setQueryData(["upgrade"], s),
    onError: (e) => toast.error(e instanceof Error ? e.message : t("删除失败")),
  })

  const s = status.data
  if (!s) {
    return (
      <div className="flex h-40 items-center justify-center">
        <Spinner />
      </div>
    )
  }
  const c = s.check
  const busy = active(s)
  const ready = s.configured && !!s.updater?.available && !busy
  const online = c.updateAvailable && c.latest && c.directUpgrade ? c.latest : undefined

  return (
    <div className="flex max-w-3xl flex-col gap-6">
      <section className="flex flex-col gap-4" aria-labelledby="upgrade-version">
        <div className="flex flex-wrap items-center gap-3">
          <h3 id="upgrade-version" className="text-lg font-semibold tabular-nums">
            {t("当前版本 {version}", { version: s.current })}
          </h3>
          {c.updateAvailable && c.latest && <Badge variant="info-light">{t("新版本 {version}", { version: c.latest })}</Badge>}
          <Button variant="outline" size="sm" className="ms-auto" disabled={!c.enabled || check.isPending} onClick={() => check.mutate()}>
            {check.isPending ? <Spinner /> : <RefreshCwIcon aria-hidden="true" />}
            {t("检查更新")}
          </Button>
        </div>
        {!c.enabled ? (
          <p className="text-sm text-muted-foreground">{t("在线更新检查已关闭（UPDATE_URL 为空）。可以从供应商获取离线升级包，在下方上传升级。")}</p>
        ) : (
          <dl className="grid grid-cols-1 gap-x-6 gap-y-2 text-sm sm:grid-cols-2">
            {[
              [t("最新版本"), c.latest || "—"],
              [t("发布时间"), fmt(c.publishedAt)],
              [t("上次检查"), fmt(c.checkedAt)],
            ].map(([k, v]) => (
              <div key={k} className="flex min-w-0 gap-3">
                <dt className="w-16 shrink-0 text-muted-foreground">{k}</dt>
                <dd className="min-w-0 truncate tabular-nums">{v}</dd>
              </div>
            ))}
          </dl>
        )}
        {c.error && (
          <Alert variant="warning">
            <AlertTitle>{(c.errorCode && CHECK_ERROR[c.errorCode]) || t("检查更新失败")}</AlertTitle>
            <AlertDescription className="font-mono text-xs break-all">{translateMessage(c.error)}</AlertDescription>
          </Alert>
        )}
        {c.latest && !c.updateAvailable && !c.error && <p className="text-sm text-muted-foreground">{t("已是最新版本。")}</p>}
        {c.updateAvailable && (
          <div className="flex flex-col gap-3">
            {!c.directUpgrade && c.minUpgradeFrom && (
              <Alert variant="warning">
                <AlertDescription>{t("当前版本不能直接升级到 {latest}，需先升级到 {min} 或更高版本。", { latest: c.latest ?? "", min: c.minUpgradeFrom })}</AlertDescription>
              </Alert>
            )}
            <NotesBox notes={c.releaseNotes} />
            <div className="flex flex-wrap items-center gap-2">
              {online && s.configured && <StartButton source="online" current={s.current} version={online} notes={c.releaseNotes} disabled={!ready} />}
              {c.downloadUrl && (
                <Button size="sm" variant="outline" asChild>
                  <a href={c.downloadUrl} target="_blank" rel="noopener noreferrer">
                    <DownloadIcon aria-hidden="true" />
                    {t("下载离线安装包")}
                  </a>
                </Button>
              )}
            </div>
          </div>
        )}
      </section>

      <Separator />

      <section className="flex flex-col gap-4" aria-labelledby="upgrade-oneclick">
        <div className="flex flex-wrap items-center gap-3">
          <h4 id="upgrade-oneclick" className="text-sm font-medium">
            {t("一键升级")}
          </h4>
          {s.configured &&
            (s.updater?.available ? (
              <Badge variant="success-light">{t("升级助手运行中 {version}", { version: s.updater.version })}</Badge>
            ) : (
              <Badge variant="warning-light">{t("升级助手未运行")}</Badge>
            ))}
        </div>
        {!s.configured ? (
          <p className="text-sm text-muted-foreground">{t("只有使用官方 Docker 安装包部署时才能在控制台一键升级。其他部署方式请按部署手册手动升级。")}</p>
        ) : (
          <>
            <p className="text-sm text-muted-foreground">
              {s.updater?.available
                ? t("升级由宿主机上的升级助手执行：校验签名、导入镜像、备份数据库、切换版本、健康检查，失败时自动回滚。")
                : t("宿主机上的升级助手没有运行。请在宿主机以 root 执行：sudo ./install.sh updater <安装目录>")}
            </p>
            {(s.job || s.pending) && (
              <div className="rounded-md border p-4">
                <Progress status={s} restarting={status.isError} />
              </div>
            )}
            <Field>
              <FieldLabel>{t("离线升级")}</FieldLabel>
              <FieldDescription>{t("无法访问互联网时，从供应商获取离线升级包和对应的签名文件，上传后升级。上传后会先校验签名、版本和架构。")}</FieldDescription>
            </Field>
            {s.upload && <NotesBox notes={s.upload.notes} />}
            {s.upload ? (
              <div className="flex flex-wrap items-center gap-3">
                <span className="text-sm font-medium tabular-nums">
                  {t("已上传 {version}（{size}）", { version: s.upload.version, size: mib(s.upload.size) })}
                </span>
                <StartButton source="offline" current={s.current} version={s.upload.version} notes={s.upload.notes} disabled={!ready} />
                <Button size="sm" variant="ghost" disabled={busy || discard.isPending} onClick={() => discard.mutate()}>
                  {t("删除")}
                </Button>
              </div>
            ) : (
              <OfflineUpload disabled={!ready} />
            )}
          </>
        )}
      </section>

      <UpdateHistory status={s} />

      {!!s.logs?.length && (
        <details className="group">
          <DetailsSummary>{t("操作明细")}</DetailsSummary>
          <ul className="flex flex-col divide-y text-sm">
            {s.logs.map((l) => (
              <li key={l.id} className="flex flex-col gap-0.5 py-2">
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                  <span className="font-medium">{ACTION[l.action] ?? l.action}</span>
                  {(l.fromVersion || l.toVersion) && (
                    <span className="tabular-nums text-muted-foreground">
                      {l.fromVersion || "?"} → {l.toVersion || "?"}
                    </span>
                  )}
                  <span className="text-muted-foreground">{JOB_STATE[l.result as JobState]?.label ?? (l.result === "ok" ? t("成功") : l.result)}</span>
                  <span className="ms-auto text-xs text-muted-foreground">
                    {l.username}
                    {l.clientIp && `（${l.clientIp}）`} · {l.created}
                  </span>
                </div>
                {l.detail && <span className="text-xs break-all text-muted-foreground">{translateMessage(l.detail)}</span>}
              </li>
            ))}
          </ul>
        </details>
      )}
    </div>
  )
}
