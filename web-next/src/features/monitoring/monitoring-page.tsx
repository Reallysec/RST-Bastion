// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { useQuery } from "@tanstack/react-query"
import { Area, AreaChart, CartesianGrid, Line, LineChart, XAxis, YAxis } from "recharts"
import { AlertCircleIcon } from "lucide-react"

import { PageHeader } from "@/components/page-header"
import { Alert, AlertDescription } from "@/components/reui/alert"
import { Frame, FramePanel } from "@/components/reui/frame"
import { ChartContainer, ChartLegend, ChartLegendContent, ChartTooltip, ChartTooltipContent, type ChartConfig } from "@/components/ui/chart"
import { Skeleton } from "@/components/ui/skeleton"
import { formatSize } from "@/features/files/file-browser"
import { api } from "@/lib/api"
import { t } from "@/lib/i18n"

type Entry = { time: string; value: number }
type IOEntry = { time: string; read: number; write: number }
type SystemLoad = {
  loadStat: { load1: number; load5: number; load15: number; percent: number }
  mem: { total: number; available: number; used: number; usedPercent: number }
  memStat: Entry[] | null
  cpu: { count: number; phyCount: number; usedPercent: number; info: { modelName: string; mhz: number }[] | null }
  cpuStat: Entry[] | null
  disk: { total: number; used: number; available: number; usedPercent: number }
  diskIO: IOEntry[] | null
  netIO: IOEntry[] | null
}

const pct = (v: number) => `${(v ?? 0).toFixed(1)}%`

function StatCard({ label, value, detail, percent }: { label: string; value: string; detail: string; percent?: number }) {
  return (
    <FramePanel className="flex flex-col gap-2">
      <span className="text-muted-foreground text-xs">{label}</span>
      <span className="text-2xl font-semibold tabular-nums">{value}</span>
      {percent !== undefined && (
        <div className="bg-muted h-1.5 overflow-hidden rounded-full" role="progressbar" aria-valuenow={Math.round(percent)} aria-label={label}>
          <div
            className={percent >= 90 ? "bg-destructive h-full transition-[width] duration-200" : "bg-primary h-full transition-[width] duration-200"}
            style={{ width: `${Math.min(100, percent)}%` }}
          />
        </div>
      )}
      <span className="text-muted-foreground truncate text-xs" title={detail}>
        {detail}
      </span>
    </FramePanel>
  )
}

const percentConfig = { value: { label: t("使用率"), color: "var(--info)" } } satisfies ChartConfig
const ioConfig = (read: string, write: string) =>
  ({ read: { label: read, color: "var(--info)" }, write: { label: write, color: "var(--success)" } }) satisfies ChartConfig

function PercentChart({ title, data }: { title: string; data: Entry[] }) {
  return (
    <FramePanel className="flex flex-col gap-3">
      <h2 className="text-sm font-medium">{title}</h2>
      <ChartContainer config={percentConfig} className="aspect-auto h-48 w-full">
        <AreaChart data={data} margin={{ left: 0, right: 8, top: 4 }}>
          <CartesianGrid vertical={false} />
          <XAxis dataKey="time" tickLine={false} axisLine={false} minTickGap={32} />
          <YAxis domain={[0, 100]} tickLine={false} axisLine={false} width={36} tickFormatter={(v: number) => `${v}%`} />
          <ChartTooltip content={<ChartTooltipContent formatter={(v) => pct(Number(v))} />} />
          <Area dataKey="value" type="monotone" stroke="var(--color-value)" fill="var(--color-value)" fillOpacity={0.15} isAnimationActive={false} />
        </AreaChart>
      </ChartContainer>
    </FramePanel>
  )
}

function IOChart({ title, data, read, write }: { title: string; data: IOEntry[]; read: string; write: string }) {
  return (
    <FramePanel className="flex flex-col gap-3">
      <h2 className="text-sm font-medium">{title}</h2>
      <ChartContainer config={ioConfig(read, write)} className="aspect-auto h-48 w-full">
        <LineChart data={data} margin={{ left: 0, right: 8, top: 4 }}>
          <CartesianGrid vertical={false} />
          <XAxis dataKey="time" tickLine={false} axisLine={false} minTickGap={32} />
          <YAxis tickLine={false} axisLine={false} width={64} tickFormatter={(v: number) => `${formatSize(v)}/s`} />
          <ChartTooltip content={<ChartTooltipContent formatter={(v, name) => `${name === "read" ? read : write} ${formatSize(Number(v))}/s`} />} />
          <ChartLegend content={<ChartLegendContent />} />
          <Line dataKey="read" type="monotone" stroke="var(--color-read)" dot={false} isAnimationActive={false} />
          <Line dataKey="write" type="monotone" stroke="var(--color-write)" dot={false} isAnimationActive={false} />
        </LineChart>
      </ChartContainer>
    </FramePanel>
  )
}

/** 堡垒机所在服务器的资源使用情况（后台每 5 秒采样，保留最近 30 个点） */
export function MonitoringPage() {
  const q = useQuery({
    queryKey: ["overview", "ps"],
    queryFn: () => api.get<SystemLoad>("/overview/ps"),
    refetchInterval: 5_000,
  })
  const d = q.data

  return (
    <div className="flex flex-col gap-6">
      <PageHeader title={t("系统监控")} description={t("堡垒机服务器自身的 CPU、内存、磁盘与网络，每 5 秒刷新")} />
      {q.error ? (
        <Alert variant="destructive">
          <AlertCircleIcon aria-hidden="true" />
          <AlertDescription>{q.error instanceof Error ? q.error.message : t("加载失败")}</AlertDescription>
        </Alert>
      ) : !d ? (
        <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
          {Array.from({ length: 4 }, (_, i) => (
            <Skeleton key={i} className="h-28 w-full" />
          ))}
        </div>
      ) : (
        <>
          <Frame className="grid gap-px sm:grid-cols-2 xl:grid-cols-4">
            <StatCard
              label="CPU"
              value={pct(d.cpu.usedPercent)}
              percent={d.cpu.usedPercent}
              detail={t("{threads} 线程 / {cores} 核 · {model}", { threads: d.cpu.count, cores: d.cpu.phyCount, model: d.cpu.info?.[0]?.modelName ?? "—" })}
            />
            <StatCard label={t("内存")} value={pct(d.mem.usedPercent)} percent={d.mem.usedPercent} detail={`${formatSize(d.mem.used)} / ${formatSize(d.mem.total)}`} />
            <StatCard label={t("磁盘（/）")} value={pct(d.disk.usedPercent)} percent={d.disk.usedPercent} detail={`${formatSize(d.disk.used)} / ${formatSize(d.disk.total)}`} />
            <StatCard
              label={t("系统负载")}
              value={(d.loadStat.load1 ?? 0).toFixed(2)}
              detail={t("1 / 5 / 15 分钟：{load}", { load: [d.loadStat.load1, d.loadStat.load5, d.loadStat.load15].map((v) => (v ?? 0).toFixed(2)).join(" / ") })}
            />
          </Frame>
          <div className="grid gap-4 lg:grid-cols-2">
            <Frame>
              <PercentChart title={t("CPU 使用率")} data={d.cpuStat ?? []} />
            </Frame>
            <Frame>
              <PercentChart title={t("内存使用率")} data={d.memStat ?? []} />
            </Frame>
            <Frame>
              <IOChart title={t("网络")} data={d.netIO ?? []} read={t("接收")} write={t("发送@@traffic")} />
            </Frame>
            <Frame>
              <IOChart title={t("磁盘 IO")} data={d.diskIO ?? []} read={t("读")} write={t("写")} />
            </Frame>
          </div>
        </>
      )}
    </div>
  )
}
