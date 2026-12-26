// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { ShieldAlertIcon } from "lucide-react"
import { Link } from "react-router"

import { Alert, AlertDescription } from "@/components/reui/alert"
import { t } from "@/lib/i18n"

import { TrialLink } from "./trial-link"

/** 功能页顶部的授权提示：说明哪些操作暂停、已有数据不受影响，并指向授权页和官网试用申请 */
export function LicenseNotice({ children }: { children: React.ReactNode }) {
  return (
    <Alert variant="warning">
      <ShieldAlertIcon aria-hidden="true" />
      <AlertDescription>
        <span>
          {children}
          <Link to="/settings?tab=license" className="ms-1 underline underline-offset-4">
            {t("查看授权")}
          </Link>
          <span aria-hidden="true" className="mx-1.5 text-muted-foreground">
            ·
          </span>
          <TrialLink className="underline underline-offset-4" />
        </span>
      </AlertDescription>
    </Alert>
  )
}
