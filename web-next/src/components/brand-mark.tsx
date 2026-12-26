// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { SquareTerminalIcon } from "lucide-react"
import { cn } from "cn"

// 自有品牌标识占位：定稿 Logo 后替换为 SVG。
export function BrandMark({ className }: { className?: string }) {
  return (
    <span
      aria-hidden="true"
      className={cn(
        "bg-primary text-primary-foreground flex size-8 shrink-0 items-center justify-center rounded-md",
        className
      )}
    >
      <SquareTerminalIcon className="size-4" />
    </span>
  )
}
