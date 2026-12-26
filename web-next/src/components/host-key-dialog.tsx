// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { useQuery } from "@tanstack/react-query"
import { AlertCircleIcon, ShieldAlertIcon } from "lucide-react"

import { Alert, AlertDescription, AlertTitle } from "@/components/reui/alert"
import { Button } from "@/components/ui/button"
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { Spinner } from "@/components/ui/spinner"
import { t } from "@/lib/i18n"

/** 后端 model.KnownHost：首次连接时记录的 SSH 主机密钥（TOFU） */
export type KnownHost = {
  keyType: string
  publicKey: string
  fingerprint: string
  address: string
  created: string
  mismatchFingerprint: string
  mismatchAddress: string
  mismatchAt: string | null
  mismatchCount: number
}

type Props = {
  /** 资产或网关名称；null 时关闭 */
  name: string | null
  queryKey: unknown[]
  load: () => Promise<KnownHost | null>
  /** 打开重置确认（由调用方弹出确认框并在成功后刷新 queryKey） */
  onReset?: () => void
  onOpenChange: (open: boolean) => void
}

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="grid grid-cols-[6rem_1fr] gap-3 text-sm">
      <dt className="text-muted-foreground">{label}</dt>
      <dd className="min-w-0 break-all">{children}</dd>
    </div>
  )
}

/** 查看记录的 SSH 主机密钥，以及最近一次因密钥不一致被拒绝的连接 */
export function HostKeyDialog({ name, queryKey, load, onReset, onOpenChange }: Props) {
  const open = name !== null
  const { data, isPending, error } = useQuery({ queryKey, queryFn: load, enabled: open })

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-lg">
        <DialogHeader>
          <DialogTitle>{t("主机密钥")}</DialogTitle>
          <DialogDescription>{t("「{name}」首次连接时记录的 SSH 主机密钥，之后的连接必须一致。", { name: name ?? "" })}</DialogDescription>
        </DialogHeader>
        {isPending ? (
          <div className="flex justify-center py-6">
            <Spinner />
          </div>
        ) : error ? (
          <Alert variant="destructive">
            <AlertCircleIcon aria-hidden="true" />
            <AlertDescription>{error instanceof Error ? error.message : t("加载失败")}</AlertDescription>
          </Alert>
        ) : !data ? (
          <p className="text-muted-foreground text-sm">{t("尚未记录，首次连接时自动记录。")}</p>
        ) : (
          <div className="flex flex-col gap-4">
            {data.mismatchAt && (
              <Alert variant="destructive">
                <ShieldAlertIcon aria-hidden="true" />
                <AlertTitle>{t("最近有连接因主机密钥不一致被拒绝")}</AlertTitle>
                <AlertDescription>
                  <p>
                    {t("{time} 收到的指纹：{fingerprint}（累计 {count} 次）", {
                      time: data.mismatchAt,
                      fingerprint: data.mismatchFingerprint,
                      count: data.mismatchCount,
                    })}
                  </p>
                  <p>{t("可能遭到中间人攻击。只有确认目标机已重装或更换了密钥时才重置。")}</p>
                </AlertDescription>
              </Alert>
            )}
            <dl className="flex flex-col gap-2">
              <Row label={t("指纹")}>
                <code className="font-mono text-xs">{data.fingerprint}</code>
              </Row>
              <Row label={t("类型")}>{data.keyType}</Row>
              <Row label={t("记录时间")}>{data.created}</Row>
              <Row label={t("记录时地址")}>{data.address}</Row>
            </dl>
          </div>
        )}
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            {t("关闭")}
          </Button>
          {onReset && data && (
            <Button variant="destructive" onClick={onReset}>
              {t("重置")}
            </Button>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}
