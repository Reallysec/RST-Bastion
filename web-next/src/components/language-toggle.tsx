// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { cn } from "cn"

import { Button } from "@/components/ui/button"
import { lang, setLang, t, type Lang } from "@/lib/i18n"

const LANGS: { value: Lang; label: string }[] = [
  { value: "zh", label: "中文" },
  { value: "en", label: "EN" },
]

/** 中英文切换，切换后整页刷新 */
export function LanguageToggle({ className }: { className?: string }) {
  return (
    <div role="radiogroup" aria-label={t("语言")} className={cn("bg-muted/60 inline-flex items-center gap-0.5 rounded-full p-0.5", className)}>
      {LANGS.map(({ value, label }) => {
        const active = lang === value
        return (
          <Button
            key={value}
            type="button"
            role="radio"
            aria-checked={active}
            variant="ghost"
            size="xs"
            onClick={() => setLang(value)}
            className={cn("h-6 rounded-full px-2 text-xs", active ? "bg-background text-foreground shadow-sm" : "text-muted-foreground hover:text-foreground")}
          >
            {label}
          </Button>
        )
      })}
    </div>
  )
}
