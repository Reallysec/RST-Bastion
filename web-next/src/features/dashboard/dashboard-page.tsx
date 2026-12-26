// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { useMemo, useState } from "react"
import { useQuery } from "@tanstack/react-query"
import { AlertCircleIcon } from "lucide-react"
import { Bar, BarChart, CartesianGrid, LabelList, Line, LineChart, XAxis, YAxis } from "recharts"

import { Alert, AlertAction, AlertDescription } from "@/components/reui/alert"
import { Frame, FramePanel } from "@/components/reui/frame"
import { Button } from "@/components/ui/button"
import {
  ChartContainer,
  ChartLegend,
  ChartLegendContent,
  ChartTooltip,
  ChartTooltipContent,
  type ChartConfig,
} from "@/components/ui/chart"
import { Skeleton } from "@/components/ui/skeleton"
import { Tabs, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { api } from "@/lib/api"
import { t } from "@/lib/i18n"

type Counter = {
  totalUser: number
  onlineUser: number
  totalAsset: number
  activeAsset: number
  offlineSession: number
  failLoginCount: number
}
/** GET /overview/date-counter：每天每个指标一行，type 为中文指标名 */
type DateCounter = { type: string; date: string; value: number }
type AssetCounter = Record<"ssh" | "rdp" | "vnc" | "telnet" | "kubernetes" | "all", number>
type Range = "week" | "month"

const KPIS: { key: keyof Counter; label: string; hint?: (c: Counter) => string }[] = [
  { key: "onlineUser", label: t("在线用户"), hint: (c) => t("共 {count} 个用户", { count: c.totalUser }) },
  { key: "activeAsset", label: t("在线资产"), hint: (c) => t("共 {count} 个资产", { count: c.totalAsset }) },
  { key: "offlineSession", label: t("历史会话") },
  { key: "failLoginCount", label: t("登录失败次数") },
]

// 分类色按固定顺序取（蓝、橙、青），亮暗两套各自校验过与卡片背景的对比度与色盲可分性
const TREND_SERIES = [
  { key: "logins", type: "登录次数", light: "#2a78d6", dark: "#3987e5" },
  { key: "users", type: "活跃用户", light: "#eb6834", dark: "#d95926" },
  { key: "assets", type: "活跃资产", light: "#1baf7a", dark: "#199e70" },
] as const
const trendConfig = Object.fromEntries(
  TREND_SERIES.map((s) => [s.key, { label: t(s.type), theme: { light: s.light, dark: s.dark } }])
) satisfies ChartConfig

const PROTOCOLS = [
  { key: "ssh", label: "SSH" },
  { key: "rdp", label: "RDP" },
  { key: "vnc", label: "VNC" },
  { key: "telnet", label: "Telnet" },
  { key: "kubernetes", label: "Kubernetes" },
] as const
const assetConfig = { count: { label: t("资产数"), theme: { light: "#2a78d6", dark: "#3987e5" } } } satisfies ChartConfig

type TrendRow = { date: string; logins: number; users: number; assets: number }

function toRows(list: DateCounter[]): TrendRow[] {
  const byDate = new Map<string, TrendRow>()
  for (const c of list) {
    const row = byDate.get(c.date) ?? { date: c.date, logins: 0, users: 0, assets: 0 }
    const series = TREND_SERIES.find((s) => s.type === c.type)
    if (series) row[series.key] = c.value
    byDate.set(c.date, row)
  }
  return [...byDate.values()].sort((a, b) => a.date.localeCompare(b.date))
}

const shortDate = (d: string) => d.slice(5)

function LoadError({ error, onRetry }: { error: unknown; onRetry: () => void }) {
  return (
    <Alert variant="destructive">
      <AlertCircleIcon aria-hidden="true" />
      <AlertDescription>{error instanceof Error ? error.message : t("加载失败")}</AlertDescription>
      <AlertAction>
        <Button size="sm" variant="outline" onClick={onRetry}>
          {t("重试")}
        </Button>
      </AlertAction>
    </Alert>
  )
}

function TrendPanel() {
  const [range, setRange] = useState<Range>("week")
  const [view, setView] = useState<"chart" | "table">("chart")
  const trend = useQuery({
    queryKey: ["overview", "date-counter", range],
    queryFn: () => api.get<DateCounter[]>("/overview/date-counter", { d: range }),
  })
  const rows = useMemo(() => toRows(trend.data ?? []), [trend.data])

  return (
    <FramePanel className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center gap-2">
        <div className="mr-auto flex flex-col gap-0.5">
          <h2 className="text-sm font-medium">{t("访问趋势")}</h2>
          <p className="text-muted-foreground text-xs">{t("每天的登录次数、登录过的用户数、被访问过的资产数")}</p>
        </div>
        <Tabs value={range} onValueChange={(v) => setRange(v as Range)}>
          <TabsList>
            <TabsTrigger value="week">{t("近 7 天")}</TabsTrigger>
            <TabsTrigger value="month">{t("近 30 天")}</TabsTrigger>
          </TabsList>
        </Tabs>
        <Tabs value={view} onValueChange={(v) => setView(v as "chart" | "table")}>
          <TabsList>
            <TabsTrigger value="chart">{t("图表")}</TabsTrigger>
            <TabsTrigger value="table">{t("表格")}</TabsTrigger>
          </TabsList>
        </Tabs>
      </div>
      {trend.isError ? (
        <LoadError error={trend.error} onRetry={() => void trend.refetch()} />
      ) : trend.isLoading ? (
        <Skeleton className="h-64 w-full" />
      ) : view === "chart" ? (
        <ChartContainer config={trendConfig} className="aspect-auto h-64 w-full">
          <LineChart data={rows} margin={{ left: 0, right: 12, top: 8 }} accessibilityLayer>
            <CartesianGrid vertical={false} />
            <XAxis dataKey="date" tickFormatter={shortDate} tickLine={false} axisLine={false} minTickGap={24} />
            <YAxis allowDecimals={false} tickLine={false} axisLine={false} width={32} />
            <ChartTooltip content={<ChartTooltipContent labelFormatter={(v) => String(v)} />} />
            {/* 默认按 dataKey 字母排序，保持与曲线定义一致的顺序 */}
            <ChartLegend content={<ChartLegendContent />} itemSorter={null} />
            {TREND_SERIES.map((s) => (
              <Line
                key={s.key}
                dataKey={s.key}
                type="linear"
                stroke={`var(--color-${s.key})`}
                strokeWidth={2}
                dot={false}
                activeDot={{ r: 4, strokeWidth: 2, stroke: "var(--card)" }}
                isAnimationActive={false}
              />
            ))}
          </LineChart>
        </ChartContainer>
      ) : (
        <div className="max-h-64 overflow-y-auto rounded-lg border">
          <table className="w-full text-sm">
            <thead className="bg-muted/50 text-muted-foreground sticky top-0 text-xs">
              <tr>
                <th className="px-3 py-2 text-left font-medium">{t("日期")}</th>
                {TREND_SERIES.map((s) => (
                  <th key={s.key} className="px-3 py-2 text-right font-medium">
                    {t(s.type)}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody className="tabular-nums">
              {[...rows].reverse().map((r) => (
                <tr key={r.date} className="border-t">
                  <td className="px-3 py-1.5">{r.date}</td>
                  <td className="px-3 py-1.5 text-right">{r.logins}</td>
                  <td className="px-3 py-1.5 text-right">{r.users}</td>
                  <td className="px-3 py-1.5 text-right">{r.assets}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </FramePanel>
  )
}

function AssetPanel() {
  const assets = useQuery({ queryKey: ["overview", "asset"], queryFn: () => api.get<AssetCounter>("/overview/asset") })
  const rows = PROTOCOLS.map((p) => ({ protocol: p.label, count: assets.data?.[p.key] ?? 0 }))

  return (
    <FramePanel className="flex flex-col gap-4">
      <div className="flex flex-col gap-0.5">
        <h2 className="text-sm font-medium">{t("资产分布")}</h2>
        <p className="text-muted-foreground text-xs">{t("按协议统计，共 {count} 个资产", { count: assets.data?.all ?? "—" })}</p>
      </div>
      {assets.isError ? (
        <LoadError error={assets.error} onRetry={() => void assets.refetch()} />
      ) : assets.isLoading ? (
        <Skeleton className="h-64 w-full" />
      ) : (
        <ChartContainer config={assetConfig} className="aspect-auto h-64 w-full">
          <BarChart data={rows} layout="vertical" margin={{ left: 0, right: 32, top: 4, bottom: 4 }} accessibilityLayer>
            <XAxis type="number" hide allowDecimals={false} />
            <YAxis type="category" dataKey="protocol" tickLine={false} axisLine={false} width={80} />
            <ChartTooltip cursor={false} content={<ChartTooltipContent hideIndicator />} />
            <Bar dataKey="count" fill="var(--color-count)" radius={[0, 4, 4, 0]} barSize={16} isAnimationActive={false}>
              <LabelList dataKey="count" position="right" className="fill-muted-foreground text-xs tabular-nums" />
            </Bar>
          </BarChart>
        </ChartContainer>
      )}
    </FramePanel>
  )
}

export function DashboardPage() {
  const { data, isLoading, isError, error, refetch } = useQuery({
    queryKey: ["overview", "counter"],
    queryFn: () => api.get<Counter>("/overview/counter"),
  })

  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-col gap-0.5">
        <h1 className="text-lg font-semibold tracking-tight">{t("控制面板")}</h1>
        <p className="text-muted-foreground text-sm">{t("平台用户、资产与会话概况")}</p>
      </div>

      {isError ? (
        <LoadError error={error} onRetry={() => void refetch()} />
      ) : (
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
          {KPIS.map((kpi) => (
            <Frame key={kpi.key}>
              <FramePanel className="flex flex-col gap-1">
                <span className="text-muted-foreground text-xs">{kpi.label}</span>
                {isLoading || !data ? (
                  <Skeleton className="h-7 w-16" />
                ) : (
                  <span className="text-2xl font-semibold tracking-tight tabular-nums">{data[kpi.key]}</span>
                )}
                {kpi.hint && data && <span className="text-muted-foreground text-xs">{kpi.hint(data)}</span>}
              </FramePanel>
            </Frame>
          ))}
        </div>
      )}

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
        <Frame className="xl:col-span-2">
          <TrendPanel />
        </Frame>
        <Frame>
          <AssetPanel />
        </Frame>
      </div>
    </div>
  )
}
