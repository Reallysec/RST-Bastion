// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import type { PasswordPolicy } from "@/features/auth/types"
import { t } from "@/lib/i18n"

/** 与后端 service/password_policy.go 的规则一致；后端仍会再校验 */
export function passwordProblem(pw: string, policy?: PasswordPolicy): string {
  const min = Math.max(8, policy?.minLength ?? 8)
  if ([...pw].length < min) return t("至少 {min} 位", { min })
  const classes = [/\p{Lu}/u, /\p{Ll}/u, /\p{Nd}/u, /[^\p{Lu}\p{Ll}\p{Nd}]/u].filter((re) => re.test(pw)).length
  const need = policy?.charClasses ?? 1
  if (classes < need) return t("需包含大写字母、小写字母、数字、符号中的至少 {count} 类", { count: need })
  return ""
}

export function passwordHint(policy?: PasswordPolicy): string {
  const parts = [t("至少 {min} 位", { min: Math.max(8, policy?.minLength ?? 8) })]
  if ((policy?.charClasses ?? 1) > 1) parts.push(t("包含大写、小写、数字、符号中的至少 {count} 类", { count: policy?.charClasses ?? 1 }))
  if ((policy?.history ?? 0) > 0) parts.push(t("不能与最近 {count} 次密码相同", { count: policy?.history ?? 0 }))
  return parts.join(t("，"))
}
