// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { useRef } from "react"
import { cn } from "cn"

import { t } from "@/lib/i18n"

/**
 * 一周 × 48 个半小时格子的时段选择。数据格式与后端 time_periods 一致：
 * key 为星期（0=周日 … 6=周六），value 为 "08:00~12:00、14:00~18:00"，结束时间 00:00 表示 24:00。
 */
export type TimePeriod = { key: number; value: string }

const DAYS = [
  { key: 1, label: t("周一") },
  { key: 2, label: t("周二") },
  { key: 3, label: t("周三") },
  { key: 4, label: t("周四") },
  { key: 5, label: t("周五") },
  { key: 6, label: t("周六") },
  { key: 0, label: t("周日") },
]
const SLOTS = 48

const slotTime = (i: number) => `${String(Math.floor(i / 2) % 24).padStart(2, "0")}:${i % 2 ? "30" : "00"}`
const timeSlot = (time: string) => {
  const [h, m] = time.split(":").map(Number)
  return h * 2 + (m >= 30 ? 1 : 0)
}

/** time_periods → 每天 48 个布尔 */
export function parsePeriods(periods: TimePeriod[] | null | undefined): Record<number, boolean[]> {
  const grid: Record<number, boolean[]> = {}
  for (const d of DAYS) grid[d.key] = Array(SLOTS).fill(false)
  for (const p of periods ?? []) {
    const row = grid[p.key]
    if (!row || !p.value) continue
    for (const range of p.value.split("、")) {
      const [s, e] = range.split("~")
      if (!s || !e) continue
      const start = timeSlot(s)
      const end = e === "00:00" ? SLOTS : timeSlot(e)
      for (let i = start; i < end && i < SLOTS; i++) row[i] = true
    }
  }
  return grid
}

/** 每天 48 个布尔 → time_periods（连续格子合并为一段） */
export function toPeriods(grid: Record<number, boolean[]>): TimePeriod[] {
  return DAYS.map(({ key }) => {
    const row = grid[key]
    const ranges: string[] = []
    let start = -1
    for (let i = 0; i <= SLOTS; i++) {
      if (i < SLOTS && row[i]) {
        if (start < 0) start = i
      } else if (start >= 0) {
        ranges.push(`${slotTime(start)}~${i === SLOTS ? "00:00" : slotTime(i)}`)
        start = -1
      }
    }
    return { key, value: ranges.join("、") }
  })
}

export function WeekTimeGrid({ value, onChange }: { value: Record<number, boolean[]>; onChange: (v: Record<number, boolean[]>) => void }) {
  // 拖动时统一涂成按下那一格的相反状态
  const paint = useRef<boolean | null>(null)
  const set = (day: number, slot: number, on: boolean) => {
    if (value[day][slot] === on) return
    const next = { ...value, [day]: value[day].slice() }
    next[day][slot] = on
    onChange(next)
  }
  const stop = () => {
    paint.current = null
  }

  return (
    <div className="flex flex-col gap-2" onPointerUp={stop} onPointerLeave={stop}>
      <div className="overflow-x-auto">
        <table className="border-separate border-spacing-[2px] text-[10px] select-none">
          <thead>
            <tr>
              <th />
              {Array.from({ length: 24 }, (_, h) => (
                <th key={h} colSpan={2} className="text-muted-foreground text-center font-normal tabular-nums">
                  {h}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {DAYS.map((d) => (
              <tr key={d.key}>
                <th className="text-muted-foreground pr-1 text-left text-xs font-normal whitespace-nowrap">{d.label}</th>
                {value[d.key].map((on, i) => (
                  <td key={i} className="p-0">
                    <button
                      type="button"
                      aria-label={`${d.label} ${slotTime(i)}-${slotTime(i + 1)}`}
                      aria-pressed={on}
                      className={cn(
                        "block h-5 w-2.5 rounded-[2px] transition-colors",
                        on ? "bg-primary" : "bg-muted hover:bg-muted-foreground/30"
                      )}
                      onPointerDown={(e) => {
                        e.preventDefault()
                        paint.current = !on
                        set(d.key, i, !on)
                      }}
                      onPointerEnter={() => paint.current !== null && set(d.key, i, paint.current)}
                      onKeyDown={(e) => {
                        if (e.key === " " || e.key === "Enter") {
                          e.preventDefault()
                          set(d.key, i, !on)
                        }
                      }}
                    />
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <div className="text-muted-foreground flex items-center gap-3 text-xs">
        <span className="flex items-center gap-1">
          <span className="bg-primary inline-block size-2.5 rounded-[2px]" />
          {t("已选")}
        </span>
        <span className="flex items-center gap-1">
          <span className="bg-muted inline-block size-2.5 rounded-[2px]" />
          {t("未选")}
        </span>
        <span>{t("按住拖动可连续选择，每格半小时")}</span>
      </div>
    </div>
  )
}
