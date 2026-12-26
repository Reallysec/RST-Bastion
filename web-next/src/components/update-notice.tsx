// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { ArrowUpCircleIcon } from "lucide-react"
import { Link } from "react-router"
import { toast } from "sonner"

import { ReleaseNotes, type ReleaseNote } from "@/components/release-notes"
import { AlertDialog, AlertDialogAction, AlertDialogContent, AlertDialogDescription, AlertDialogFooter, AlertDialogHeader, AlertDialogTitle } from "@/components/ui/alert-dialog"
import { Button } from "@/components/ui/button"
import { useAuth } from "@/features/auth/auth-context"
import { SUPER_ADMIN_ID } from "@/features/auth/types"
import { api } from "@/lib/api"
import { t } from "@/lib/i18n"

type Notice = { current: string; latest?: string; updated?: { from: string; to: string; notes: ReleaseNote[] } }

/** 更新后的提示：点「知道了」后服务端记下，所有管理员都不再显示 */
function UpdatedDialog({ updated }: { updated: NonNullable<Notice["updated"]> }) {
  const queryClient = useQueryClient()
  const ack = useMutation({
    mutationFn: () => api.post("/upgrade/ack"),
    onSuccess: () => queryClient.setQueryData<Notice>(["upgrade-notice"], (n) => n && { ...n, updated: undefined }),
    onError: (e) => toast.error(e instanceof Error ? e.message : t("操作失败")),
  })
  return (
    <AlertDialog open>
      <AlertDialogContent className="data-[size=default]:sm:max-w-lg">
        <AlertDialogHeader>
          <AlertDialogTitle>{t("已从 {from} 更新到 {to}", { from: updated.from, to: updated.to })}</AlertDialogTitle>
          <AlertDialogDescription className="sr-only">{t("更新内容")}</AlertDialogDescription>
        </AlertDialogHeader>
        <div className="max-h-[60vh] overflow-y-auto" tabIndex={0} role="region" aria-label={t("更新内容")}>
          <ReleaseNotes notes={updated.notes} />
        </div>
        <AlertDialogFooter>
          <AlertDialogAction
            disabled={ack.isPending}
            onClick={(e) => {
              e.preventDefault()
              ack.mutate()
            }}
          >
            {t("知道了")}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  )
}

/** 顶栏的新版本提醒和更新后的提示：只对超级管理员显示，且只有签名有效的版本信息才会提示（后端校验） */
export function UpdateNotice() {
  const { user } = useAuth()
  const isSuper = user?.id === SUPER_ADMIN_ID
  const notice = useQuery({
    queryKey: ["upgrade-notice"],
    queryFn: () => api.get<Notice>("/upgrade/notice"),
    enabled: isSuper,
    staleTime: 5 * 60_000,
    refetchInterval: 30 * 60_000,
    retry: false,
  })
  if (!isSuper || !notice.data) return null
  const { latest, updated } = notice.data
  return (
    <>
      {latest && (
        <Button variant="ghost" size="sm" className="text-info" asChild>
          <Link to="/settings?tab=upgrade">
            <ArrowUpCircleIcon aria-hidden="true" />
            {t("新版本 {version}", { version: latest })}
          </Link>
        </Button>
      )}
      {updated && <UpdatedDialog updated={updated} />}
    </>
  )
}
