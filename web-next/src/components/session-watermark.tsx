// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { useEffect, useMemo, useState } from "react"

import { useAuth } from "@/features/auth/auth-context"

function stamp() {
  const d = new Date()
  const p = (n: number) => String(n).padStart(2, "0")
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`
}

function escapeXml(s: string) {
  return s.replace(/[<>&'"]/g, (c) => ({ "<": "&lt;", ">": "&gt;", "&": "&amp;", "'": "&apos;", '"': "&quot;" })[c] ?? c)
}

/**
 * 会话水印：系统设置开启后，在终端 / 远程桌面上方平铺「用户名 + 时间」，便于追溯截屏外泄。
 * 不拦截鼠标键盘（pointer-events: none），每分钟刷新时间。
 */
export function SessionWatermark() {
  const { user } = useAuth()
  const [now, setNow] = useState(stamp)
  useEffect(() => {
    const t = window.setInterval(() => setNow(stamp()), 60_000)
    return () => window.clearInterval(t)
  }, [])

  const label = user ? (user.nickname && user.nickname !== user.username ? `${user.nickname}（${user.username}）` : user.username) : ""
  const background = useMemo(() => {
    const svg =
      `<svg xmlns="http://www.w3.org/2000/svg" width="320" height="180">` +
      `<g transform="rotate(-24 160 90)" fill="rgba(255,255,255,0.13)" font-size="14" font-family="sans-serif" text-anchor="middle">` +
      `<text x="160" y="84">${escapeXml(label)}</text><text x="160" y="104">${escapeXml(now)}</text></g></svg>`
    return `url("data:image/svg+xml;charset=utf-8,${encodeURIComponent(svg)}")`
  }, [label, now])

  if (!user?.watermark) return null
  return <div aria-hidden="true" className="pointer-events-none absolute inset-0 z-10 select-none" style={{ backgroundImage: background }} />
}
