// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { Link } from "react-router"

import { Button } from "@/components/ui/button"
import { Empty, EmptyContent, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty"
import { t } from "@/lib/i18n"

export function NotFound() {
  return (
    <Empty>
      <EmptyHeader>
        <EmptyTitle>{t("页面不存在")}</EmptyTitle>
        <EmptyDescription>{t("该页面可能尚未迁移到新版界面，或地址有误。")}</EmptyDescription>
      </EmptyHeader>
      <EmptyContent>
        <Button asChild>
          <Link to="/">{t("返回控制面板")}</Link>
        </Button>
      </EmptyContent>
    </Empty>
  )
}
