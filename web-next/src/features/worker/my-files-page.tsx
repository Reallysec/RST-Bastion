// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { useQuery, useQueryClient } from "@tanstack/react-query"
import { AlertCircleIcon } from "lucide-react"

import { PageHeader } from "@/components/page-header"
import { Alert, AlertDescription } from "@/components/reui/alert"
import { Frame, FramePanel } from "@/components/reui/frame"
import { Skeleton } from "@/components/ui/skeleton"
import { FileBrowser, formatSize } from "@/features/files/file-browser"
import { api } from "@/lib/api"
import { t } from "@/lib/i18n"

type MyStorage = { id: string; name: string; limitSize: number; usedSize: number }

const FULL = { upload: true, download: true, delete: true, rename: true, edit: true, mkdir: true }

/** 自己的默认文件空间：RDP 会话开启磁盘映射时，远程桌面里看到的就是这里的文件 */
export function MyFilesPage() {
  const queryClient = useQueryClient()
  const storage = useQuery({ queryKey: ["account", "storage"], queryFn: () => api.get<MyStorage>("/account/storage") })
  const s = storage.data
  const pct = s && s.limitSize > 0 ? Math.min(100, Math.round((Math.max(s.usedSize, 0) / s.limitSize) * 100)) : 0

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-6">
      <PageHeader title={t("我的文件")} description={t("个人文件空间，可在 RDP 远程桌面中通过映射盘访问")} />
      {storage.error ? (
        <Alert variant="destructive">
          <AlertCircleIcon aria-hidden="true" />
          <AlertDescription>{storage.error instanceof Error ? storage.error.message : t("加载失败")}</AlertDescription>
        </Alert>
      ) : !s ? (
        <Skeleton className="h-96 w-full" />
      ) : (
        <Frame className="flex min-h-0 flex-1 flex-col">
          <FramePanel className="flex min-h-[28rem] flex-1 flex-col gap-4">
            <div className="flex flex-wrap items-center gap-3 text-xs">
              <span className="text-muted-foreground">{t("已用")}</span>
              {s.limitSize > 0 ? (
                <>
                  <div className="bg-muted h-1.5 w-40 overflow-hidden rounded-full" role="progressbar" aria-valuenow={pct} aria-label={t("已用空间")}>
                    <div className={pct >= 90 ? "bg-destructive h-full" : "bg-primary h-full"} style={{ width: `${pct}%` }} />
                  </div>
                  <span className="tabular-nums">
                    {formatSize(s.usedSize)} / {formatSize(s.limitSize)}
                  </span>
                </>
              ) : (
                <span className="tabular-nums">{t("{size}（不限）", { size: formatSize(s.usedSize) })}</span>
              )}
            </div>
            <FileBrowser
              base={`/storages/${s.id}`}
              permissions={FULL}
              onChange={() => void queryClient.invalidateQueries({ queryKey: ["account", "storage"] })}
            />
          </FramePanel>
        </Frame>
      )}
    </div>
  )
}
