// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { ee } from "@/ee-registry"
import { ApiError } from "@/lib/api"
import type { LoginReviewPending } from "./types"

/** 后端 code 102：账号验证通过，但登录策略要求审批（由企业版的 LoginReview 组件等待结果） */
const NEED_REVIEW = 102

export function reviewPendingOf(e: unknown): LoginReviewPending | null {
  if (!ee.LoginReview || !(e instanceof ApiError) || e.code !== NEED_REVIEW) return null
  const d = e.data as Partial<LoginReviewPending> | null
  return d?.ticketId && d.secret ? { ticketId: d.ticketId, secret: d.secret, deadline: d.deadline ?? 0 } : null
}
