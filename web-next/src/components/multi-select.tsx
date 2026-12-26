// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { useMemo, useState } from "react"
import { ChevronsUpDownIcon, XIcon } from "lucide-react"

import { Badge } from "@/components/reui/badge"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { Input } from "@/components/ui/input"
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover"
import { ScrollArea } from "@/components/ui/scroll-area"
import { Spinner } from "@/components/ui/spinner"
import { t } from "@/lib/i18n"

export type Option = { value: string; label: string; hint?: string }

type Props = {
  id?: string
  options: Option[]
  value: string[]
  onChange: (value: string[]) => void
  placeholder?: string
  emptyText?: string
  loading?: boolean
  /** 由调用方按关键字在服务端搜索：设置后不在本地过滤 options */
  onSearch?: (keyword: string) => void
  "aria-invalid"?: boolean
}

/** 可搜索的多选：触发器里显示已选标签，弹层内为带勾选框的列表 */
export function MultiSelect({
  id,
  options,
  value,
  onChange,
  placeholder = t("请选择"),
  emptyText = t("没有可选项"),
  loading,
  onSearch,
  ...rest
}: Props) {
  const [open, setOpen] = useState(false)
  const [keyword, setKeyword] = useState("")
  const selected = useMemo(() => new Set(value), [value])
  const labels = useMemo(() => new Map(options.map((o) => [o.value, o.label])), [options])
  const filtered = useMemo(() => {
    const k = keyword.trim().toLowerCase()
    return k && !onSearch ? options.filter((o) => `${o.label} ${o.hint ?? ""}`.toLowerCase().includes(k)) : options
  }, [options, keyword, onSearch])

  const toggle = (v: string) => onChange(selected.has(v) ? value.filter((x) => x !== v) : [...value, v])

  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger asChild>
        <Button
          id={id}
          type="button"
          variant="outline"
          role="combobox"
          aria-expanded={open}
          aria-invalid={rest["aria-invalid"]}
          className="h-auto min-h-8 w-full justify-between gap-2 px-2.5 py-1.5 font-normal"
        >
          {value.length === 0 ? (
            <span className="text-muted-foreground">{placeholder}</span>
          ) : (
            <span className="flex flex-wrap gap-1">
              {value.slice(0, 6).map((v) => (
                <Badge key={v} variant="secondary" size="sm" className="gap-1">
                  {labels.get(v) ?? v}
                  <span
                    role="button"
                    tabIndex={-1}
                    aria-label={t("移除 {label}", { label: labels.get(v) ?? v })}
                    className="opacity-60 hover:opacity-100"
                    onPointerDown={(e) => e.preventDefault()}
                    onClick={(e) => {
                      e.stopPropagation()
                      toggle(v)
                    }}
                  >
                    <XIcon className="size-3" aria-hidden="true" />
                  </span>
                </Badge>
              ))}
              {value.length > 6 && (
                <Badge variant="secondary" size="sm">
                  +{value.length - 6}
                </Badge>
              )}
            </span>
          )}
          <ChevronsUpDownIcon className="size-4 shrink-0 opacity-50" aria-hidden="true" />
        </Button>
      </PopoverTrigger>
      <PopoverContent className="w-(--radix-popover-trigger-width) p-0" align="start">
        <div className="border-b p-2">
          <Input
            placeholder={t("搜索")}
            aria-label={t("搜索选项")}
            value={keyword}
            onChange={(e) => {
              setKeyword(e.target.value)
              onSearch?.(e.target.value)
            }}
            className="h-8"
          />
        </div>
        {loading ? (
          <div className="text-muted-foreground flex items-center justify-center gap-2 p-4 text-sm">
            <Spinner />
            {t("加载中")}
          </div>
        ) : filtered.length === 0 ? (
          <div className="text-muted-foreground p-4 text-center text-sm">{emptyText}</div>
        ) : (
          <ScrollArea className="max-h-64">
            <div role="listbox" aria-multiselectable="true" className="flex flex-col p-1">
              {filtered.map((o) => (
                <label
                  key={o.value}
                  className="hover:bg-accent flex cursor-pointer items-center gap-2 rounded-sm px-2 py-1.5 text-sm transition-colors"
                >
                  <Checkbox checked={selected.has(o.value)} onCheckedChange={() => toggle(o.value)} />
                  <span className="truncate">{o.label}</span>
                  {o.hint && <span className="text-muted-foreground ml-auto truncate text-xs">{o.hint}</span>}
                </label>
              ))}
            </div>
          </ScrollArea>
        )}
        {value.length > 0 && (
          <div className="flex items-center justify-between border-t px-2 py-1.5 text-xs">
            <span className="text-muted-foreground">{t("已选 {count} 项", { count: value.length })}</span>
            <Button type="button" size="xs" variant="ghost" onClick={() => onChange([])}>
              {t("清空")}
            </Button>
          </div>
        )}
      </PopoverContent>
    </Popover>
  )
}
