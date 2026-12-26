// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { useQuery } from "@tanstack/react-query"
import { KeyRoundIcon } from "lucide-react"
import { useSearchParams } from "react-router"

import { Frame, FrameDescription, FramePanel, FrameTitle } from "@/components/reui/frame"
import { Button } from "@/components/ui/button"
import { assetAccountApi, type AccountOption } from "@/features/assets/asset-api"
import { t } from "@/lib/i18n"

/**
 * 接入前确定登录账号：URL 里已有 accountId 就用它；资产只有一个可用账号时直接使用；
 * 有多个时返回 needPick，由页面显示选择面板。默认账号的 id 为空字符串。
 * 查询失败（例如没有授权）时按默认账号继续，由创建会话的接口返回具体原因。
 */
export function useAccountChoice(assetId: string) {
  const [params, setParams] = useSearchParams()
  const chosen = params.get("accountId")
  const options = useQuery({
    queryKey: ["account-options", assetId],
    queryFn: () => assetAccountApi.options(assetId),
    enabled: assetId !== "" && chosen === null,
    retry: false,
  })

  let accountId: string | undefined
  if (chosen !== null) accountId = chosen
  else if (!assetId || options.isError) accountId = ""
  else if (options.data && options.data.length <= 1) accountId = options.data[0]?.id ?? ""

  const choose = (id: string) =>
    setParams(
      (p) => {
        p.set("accountId", id)
        return p
      },
      { replace: true }
    )

  return { accountId, needPick: accountId === undefined && (options.data?.length ?? 0) > 1, options: options.data ?? [], choose }
}

export function AccountPicker({ name, options, onChoose }: { name: string; options: AccountOption[]; onChoose: (id: string) => void }) {
  return (
    <div className="flex flex-1 items-center justify-center p-4">
      <Frame className="w-full max-w-sm">
        <FramePanel className="flex flex-col gap-4">
          <div className="flex flex-col gap-1">
            <FrameTitle>{t("选择登录账号")}</FrameTitle>
            <FrameDescription>
              {name ? t("「{name}」上有多个可用账号，请选择用哪个账号登录。", { name }) : t("该资产上有多个可用账号，请选择用哪个账号登录。")}
            </FrameDescription>
          </div>
          <div className="flex flex-col gap-2">
            {options.map((o) => (
              <Button key={o.id || "default"} variant="outline" className="h-auto justify-start py-2" onClick={() => onChoose(o.id)}>
                <KeyRoundIcon aria-hidden="true" />
                <span className="flex flex-col items-start gap-0.5">
                  <span>{o.name}</span>
                  <span className="text-muted-foreground font-mono text-xs">{o.username}</span>
                </span>
              </Button>
            ))}
          </div>
        </FramePanel>
      </Frame>
    </div>
  )
}
