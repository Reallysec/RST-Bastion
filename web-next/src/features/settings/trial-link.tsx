// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { ExternalLinkIcon } from "lucide-react"

import { lang, t } from "@/lib/i18n"
import { cn } from "@/lib/utils"

// 官网试用申请：各产品统一走 /products/<slug>/trial（官网 302 到 /trial?product=<slug>），中文不加前缀，英文加 /en。
// slug 与官网产品目录一致（license-server/scripts/products/bastion.json）。
const PRODUCT_SLUG = "rst-bastion"
export const TRIAL_URL = `https://reallysec.com${lang === "en" ? "/en" : ""}/products/${PRODUCT_SLUG}/trial`

/** 到官网申请试用的外链，新标签页打开 */
export function TrialLink({ className, children }: { className?: string; children?: React.ReactNode }) {
  return (
    <a href={TRIAL_URL} target="_blank" rel="noopener noreferrer" className={cn("inline-flex items-center gap-1", className)}>
      {children ?? t("到官网申请试用")}
      <ExternalLinkIcon className="size-3.5 shrink-0" aria-hidden="true" />
      <span className="sr-only">{t("（在新标签页打开）")}</span>
    </a>
  )
}
