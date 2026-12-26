// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { api, type Page } from "@/lib/api"

// 站内通知（后端 server/api/notification.go）

export type Notification = {
  id: string
  event: string
  title: string
  content: string
  link: string
  read: boolean
  created: string
}

export const notificationApi = {
  paging: (q: { pageIndex: number; pageSize: number; unread?: boolean }) => api.get<Page<Notification>>("/account/notifications/paging", q),
  unread: () => api.get<{ unread: number; pendingApprovals: number; tickets?: boolean }>("/account/notifications/unread"),
  read: (ids: string[]) => api.post<null>("/account/notifications/read", { ids }),
  test: (channel: "email" | "webhook") => api.post<null>("/notifications/test", { channel }),
}
