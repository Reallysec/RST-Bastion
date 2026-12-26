// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { useState } from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { CloudUploadIcon, PlugZapIcon } from "lucide-react"
import { toast } from "sonner"

import { Alert, AlertDescription } from "@/components/reui/alert"
import { Badge } from "@/components/reui/badge"
import { Button } from "@/components/ui/button"
import { Field, FieldDescription, FieldGroup, FieldLabel } from "@/components/ui/field"
import { InputGroup, InputGroupInput } from "@/components/ui/input-group"
import { Separator } from "@/components/ui/separator"
import { Spinner } from "@/components/ui/spinner"
import { Switch } from "@/components/ui/switch"
import { api } from "@/lib/api"
import { t, translateMessage } from "@/lib/i18n"

// 与后端 server/service/recording_storage.go 一致
type StorageView = {
  enabled: boolean
  endpoint: string
  region: string
  bucket: string
  prefix: string
  accessKey: string
  accessKeySet: boolean
  secretKeySet: boolean
  pathStyle: boolean
  skipVerify: boolean
  keepLocal: boolean
}

type StorageStatus = {
  pending: number
  uploaded: number
  failed: number
  deleting: number
  failures: { sessionId: string; lastError: string; attempts: number; nextAttempt: string }[]
}

type Form = Omit<StorageView, "accessKeySet" | "secretKeySet"> & { secretKey: string }

const errMsg = (e: unknown, fallback: string) => (e instanceof Error ? e.message : fallback)

function Text({ id, label, value, onChange, disabled, placeholder, type = "text", hint }: { id: string; label: string; value: string; onChange: (v: string) => void; disabled: boolean; placeholder?: string; type?: "text" | "password"; hint?: string }) {
  return (
    <Field>
      <FieldLabel htmlFor={id}>{label}</FieldLabel>
      <InputGroup>
        <InputGroupInput id={id} type={type} autoComplete={type === "password" ? "new-password" : "off"} placeholder={placeholder} disabled={disabled} value={value} onChange={(e) => onChange(e.target.value)} />
      </InputGroup>
      {hint && <FieldDescription>{hint}</FieldDescription>}
    </Field>
  )
}

function Toggle({ id, label, checked, onChange, disabled, hint }: { id: string; label: string; checked: boolean; onChange: (v: boolean) => void; disabled: boolean; hint?: string }) {
  return (
    <Field orientation="horizontal" className="justify-between">
      <div className="flex flex-col gap-0.5">
        <FieldLabel htmlFor={id}>{label}</FieldLabel>
        {hint && <FieldDescription>{hint}</FieldDescription>}
      </div>
      <Switch id={id} checked={checked} disabled={disabled} onCheckedChange={onChange} />
    </Field>
  )
}

function StorageForm({ initial, canEdit }: { initial: StorageView; canEdit: boolean }) {
  const queryClient = useQueryClient()
  const [v, setV] = useState<Form>({ ...initial, accessKey: "", secretKey: "" })
  const set = <K extends keyof Form>(k: K, value: Form[K]) => setV((p) => ({ ...p, [k]: value }))
  const disabled = !canEdit
  const body = () => v

  const save = useMutation({
    mutationFn: () => api.put<{ warning?: string } | null>("/object-storage", body()),
    onSuccess: (r) => {
      // 改了地址而旧地址上还有录像：保存成功，但提示这些录像暂时无法回放
      if (r?.warning) toast.warning(translateMessage(r.warning), { duration: 10_000 })
      else toast.success(t("已保存"))
      void queryClient.invalidateQueries({ queryKey: ["object-storage"] })
    },
    onError: (e) => toast.error(errMsg(e, t("保存失败"))),
  })
  const test = useMutation({
    mutationFn: () => api.post<null>("/object-storage/test", body()),
    onSuccess: () => toast.success(t("连接成功，可以读写存储桶")),
    onError: (e) => toast.error(errMsg(e, t("连接失败"))),
  })

  return (
    <form
      className="flex flex-col gap-6"
      onSubmit={(e) => {
        e.preventDefault()
        save.mutate()
      }}
    >
      <FieldGroup className="max-w-xl gap-4">
        <Toggle
          id="os-enabled"
          label={t("会话结束后上传录像")}
          disabled={disabled}
          checked={v.enabled}
          onChange={(c) => set("enabled", c)}
        />
        <Text id="os-endpoint" label={t("服务地址")} placeholder="https://s3.amazonaws.com" disabled={disabled} value={v.endpoint} onChange={(x) => set("endpoint", x)} />
        <Text id="os-bucket" label={t("存储桶")} disabled={disabled} value={v.bucket} onChange={(x) => set("bucket", x)} />
        <Text
          id="os-access-key"
          label="Access Key"
          placeholder={initial.accessKeySet ? t("{key}，留空表示不修改", { key: initial.accessKey }) : undefined}
          disabled={disabled}
          value={v.accessKey}
          onChange={(x) => set("accessKey", x)}
        />
        <Text
          id="os-secret-key"
          type="password"
          label="Secret Key"
          placeholder={initial.secretKeySet ? t("已设置，留空表示不修改") : undefined}
          disabled={disabled}
          value={v.secretKey}
          onChange={(x) => set("secretKey", x)}
        />
        <Toggle id="os-keep-local" label={t("保留本地副本")} hint={t("关闭时上传并校验成功后删除本地录像")} disabled={disabled} checked={v.keepLocal} onChange={(c) => set("keepLocal", c)} />
        <details className="group">
          <summary className="text-muted-foreground hover:text-foreground cursor-pointer text-sm transition-colors">{t("高级选项")}</summary>
          <FieldGroup className="mt-4 gap-4">
            <Text id="os-region" label={t("区域")} placeholder="us-east-1" disabled={disabled} value={v.region} onChange={(x) => set("region", x)} />
            <Text id="os-prefix" label={t("对象键前缀")} placeholder="bastion" disabled={disabled} value={v.prefix} onChange={(x) => set("prefix", x)} />
            <Toggle id="os-path-style" label={t("路径风格访问")} hint={t("MinIO 等私有部署通常需要开启")} disabled={disabled} checked={v.pathStyle} onChange={(c) => set("pathStyle", c)} />
            <Toggle id="os-skip-verify" label={t("跳过证书校验")} hint={t("仅用于测试环境")} disabled={disabled} checked={v.skipVerify} onChange={(c) => set("skipVerify", c)} />
          </FieldGroup>
        </details>
      </FieldGroup>
      {canEdit && (
        <div className="flex flex-wrap gap-2">
          <Button type="submit" disabled={save.isPending}>
            {save.isPending && <Spinner />}
            {t("保存")}
          </Button>
          <Button type="button" variant="outline" disabled={test.isPending} onClick={() => test.mutate()}>
            {test.isPending ? <Spinner /> : <PlugZapIcon aria-hidden="true" />}
            {t("测试连接")}
          </Button>
        </div>
      )}
    </form>
  )
}

function UploadStatus({ canEdit, enabled }: { canEdit: boolean; enabled: boolean }) {
  const queryClient = useQueryClient()
  const status = useQuery({ queryKey: ["object-storage", "status"], queryFn: () => api.get<StorageStatus>("/object-storage/status"), refetchInterval: 10_000 })
  const migrate = useMutation({
    mutationFn: () => api.post<{ queued: number; retried: number }>("/object-storage/migrate"),
    onSuccess: (r) => {
      toast.success(t("已排队上传 {queued} 个录像，重试 {retried} 个", { queued: r.queued, retried: r.retried }))
      void queryClient.invalidateQueries({ queryKey: ["object-storage", "status"] })
    },
    onError: (e) => toast.error(errMsg(e, t("操作失败"))),
  })
  const s = status.data
  return (
    <section className="flex max-w-xl flex-col gap-3" aria-labelledby="os-status">
      <h4 id="os-status" className="text-sm font-medium">
        {t("上传状态")}
      </h4>
      {s && (
        <div className="flex flex-wrap gap-2" data-testid="object-storage-status">
          <Badge variant="success-light">{t("已上传 {n}", { n: s.uploaded })}</Badge>
          <Badge variant="info-light">{t("等待上传 {n}", { n: s.pending })}</Badge>
          {s.failed > 0 && <Badge variant="destructive-light">{t("失败 {n}", { n: s.failed })}</Badge>}
          {s.deleting > 0 && <Badge variant="warning-light">{t("等待删除 {n}", { n: s.deleting })}</Badge>}
        </div>
      )}
      {s && s.failures.length > 0 && (
        <ul className="flex flex-col divide-y rounded-lg border text-xs">
          {s.failures.map((f) => (
            <li key={f.sessionId} className="flex flex-col gap-0.5 px-3 py-2">
              <span className="font-mono">{f.sessionId}</span>
              <span className="text-destructive break-all">{translateMessage(f.lastError)}</span>
            </li>
          ))}
        </ul>
      )}
      {canEdit && (
        <div>
          <Button type="button" variant="outline" disabled={!enabled || migrate.isPending} onClick={() => migrate.mutate()}>
            {migrate.isPending ? <Spinner /> : <CloudUploadIcon aria-hidden="true" />}
            {t("上传已有录像")}
          </Button>
        </div>
      )}
    </section>
  )
}

/** 系统设置 → 录像存储：会话录像上传到 S3 兼容的对象存储 */
export function ObjectStoragePanel({ canEdit }: { canEdit: boolean }) {
  const config = useQuery({ queryKey: ["object-storage"], queryFn: () => api.get<StorageView>("/object-storage") })
  if (config.error) {
    return (
      <Alert variant="destructive">
        <AlertDescription>{errMsg(config.error, t("加载失败"))}</AlertDescription>
      </Alert>
    )
  }
  if (!config.data) {
    return (
      <div className="flex h-40 items-center justify-center">
        <Spinner />
      </div>
    )
  }
  return (
    <div className="flex flex-col gap-6">
      <StorageForm key={config.dataUpdatedAt} initial={config.data} canEdit={canEdit} />
      <Separator />
      <UploadStatus canEdit={canEdit} enabled={config.data.enabled} />
    </div>
  )
}
