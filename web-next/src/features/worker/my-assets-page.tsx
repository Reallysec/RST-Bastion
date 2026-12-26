// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { useMemo, useState } from "react"
import { useQuery } from "@tanstack/react-query"
import { type ColumnDef, useTable } from "@tanstack/react-table"
import { PlugIcon, PlugZapIcon, TerminalSquareIcon } from "lucide-react"

import { GridPanel } from "@/components/grid-panel"
import { PageHeader } from "@/components/page-header"
import { SearchInput } from "@/components/search-input"
import { Badge } from "@/components/reui/badge"
import { dataGridFeatures, type DataGridFeatures } from "@/components/reui/data-grid/data-grid"
import { DataGridColumnHeader } from "@/components/reui/data-grid/data-grid-column-header"
import { Button } from "@/components/ui/button"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { accessPath } from "@/features/access/session-api"
import { isDatabase, PROTOCOLS } from "@/features/assets/asset-api"
import { NativeAccessDialog } from "@/features/database/native-access-dialog"
import { api, type Page } from "@/lib/api"
import { useListQuery } from "@/lib/use-list-query"
import { useServerGrid } from "@/lib/use-server-grid"
import { t } from "@/lib/i18n"
import { NativeClientDialog } from "./native-client-dialog"

/** /worker/assets/paging：后端已清空 ip、port，普通用户看不到资产的真实地址 */
type MyAsset = {
  id: string
  name: string
  description: string
  protocol: string
  active: boolean
  activeMessage: string
  tags: string
  lastAccessTime: string
}

const ALL = "all"
const blankTime = (v: string) => (v && !v.startsWith("0001") ? v : "")
const protocolLabel = (p: string) => PROTOCOLS.find((x) => x.value === p)?.label ?? p

export function MyAssetsPage() {
  const list = useListQuery("q")
  const keyword = list.draft
  const name = list.committed
  const protocolParam = list.params.get("protocol")
  const protocol = PROTOCOLS.some((p) => p.value === protocolParam) ? (protocolParam as string) : ALL
  const tagParam = list.params.get("tag") ?? ""
  const [nativeOf, setNativeOf] = useState<MyAsset | null>(null)
  const [native, setNative] = useState<MyAsset | null>(null)

  const tags = useQuery({ queryKey: ["worker", "asset-tags"], queryFn: () => api.get<string[] | null>("/worker/assets/tags") })
  const knownTags = (tags.data ?? []).filter((item) => item && item !== "-")
  const tag = !tagParam || knownTags.length === 0 || knownTags.includes(tagParam) ? tagParam || ALL : ALL
  const filterKey = `${name}\0${protocol}\0${tag}`
  const [seenFilter, setSeenFilter] = useState(filterKey)
  const grid = useServerGrid<MyAsset>({
    key: ["worker", "assets", name, protocol, tag],
    fetch: (p, signal) =>
      api.get<Page<MyAsset>>(
        "/worker/assets/paging",
        { ...p, name, protocol: protocol === ALL ? undefined : protocol, tags: tag === ALL ? undefined : tag },
        signal
      ),
    sortFields: { name: "name", protocol: "protocol", lastAccessTime: "lastAccessTime" },
  })
  if (seenFilter !== filterKey) {
    setSeenFilter(filterKey)
    grid.resetPage()
  }

  const columns = useMemo<ColumnDef<DataGridFeatures, MyAsset>[]>(
    () => [
      {
        accessorKey: "name",
        id: "name",
        header: ({ column }) => <DataGridColumnHeader column={column} title={t("名称")} />,
        cell: ({ row }) => (
          <div className="flex min-w-0 flex-col">
            <span className="truncate font-medium">{row.original.name}</span>
            {row.original.description && row.original.description !== "-" && (
              <span className="text-muted-foreground truncate text-xs">{row.original.description}</span>
            )}
          </div>
        ),
        size: 240,
      },
      {
        accessorKey: "protocol",
        id: "protocol",
        header: ({ column }) => <DataGridColumnHeader column={column} title={t("协议")} />,
        cell: ({ row }) => (
          <Badge variant="secondary" size="sm">
            {protocolLabel(row.original.protocol)}
          </Badge>
        ),
        size: 100,
      },
      {
        accessorKey: "tags",
        id: "tags",
        header: t("标签"),
        cell: ({ row }) => (
          <div className="flex flex-wrap gap-1">
            {(row.original.tags || "")
              .split(",")
              .filter((t) => t && t !== "-")
              .map((t) => (
                <Badge key={t} variant="outline" size="sm">
                  {t}
                </Badge>
              ))}
          </div>
        ),
        enableSorting: false,
        size: 180,
      },
      {
        accessorKey: "active",
        id: "active",
        header: t("状态"),
        cell: ({ row }) =>
          row.original.active ? (
            <Badge variant="success-light" size="sm">
              {t("在线")}
            </Badge>
          ) : (
            <Badge variant="destructive-light" size="sm" title={row.original.activeMessage}>
              {t("离线")}
            </Badge>
          ),
        enableSorting: false,
        size: 80,
      },
      {
        accessorKey: "lastAccessTime",
        id: "lastAccessTime",
        header: ({ column }) => <DataGridColumnHeader column={column} title={t("最后接入")} />,
        cell: ({ row }) => (
          <span className="text-muted-foreground text-xs tabular-nums">{blankTime(row.original.lastAccessTime) || "—"}</span>
        ),
        size: 160,
      },
      {
        id: "actions",
        header: () => <span className="sr-only">{t("操作")}</span>,
        cell: ({ row }) => (
          <div className="flex justify-end gap-1">
            {isDatabase(row.original.protocol) && (
              <Button size="sm" variant="ghost" onClick={() => setNativeOf(row.original)}>
                <PlugIcon aria-hidden="true" />
                {t("客户端")}
              </Button>
            )}
            {row.original.protocol === "ssh" && (
              <Button
                size="sm"
                variant="ghost"
                aria-label={t("原生客户端")}
                title={t("原生客户端")}
                data-testid="native-client"
                onClick={() => setNative(row.original)}
              >
                <TerminalSquareIcon aria-hidden="true" />
              </Button>
            )}
            <Button size="sm" variant="outline" onClick={() => window.open(accessPath(row.original), "_blank", "noopener")}>
              <PlugZapIcon aria-hidden="true" />
              {t("接入")}
            </Button>
          </div>
        ),
        enableSorting: false,
        size: 180,
      },
    ],
    []
  )
  const table = useTable({ features: dataGridFeatures, columns, data: grid.rows, getRowId: (r: MyAsset) => r.id, ...grid.tableOptions })
  const filtered = Boolean(name) || protocol !== ALL || tag !== ALL

  return (
    <div className="flex flex-col gap-6">
      <PageHeader title={t("我的资产")} description={t("接入会被录像审计")} />
      <GridPanel
        table={table}
        total={grid.total}
        isLoading={grid.isLoading}
        error={grid.query.error}
        onRetry={() => void grid.query.refetch()}
        emptyMessage={filtered ? t("没有符合条件的资产") : t("还没有被授权的资产，请联系管理员")}
        toolbar={
          <>
            <SearchInput
              value={keyword}
              onChange={list.setDraft}
              placeholder={t("搜索资产名称")}
            />
            <Select
              value={protocol}
              onValueChange={(v) => list.setParam("protocol", v, ALL)}
            >
              <SelectTrigger className="sm:w-36" aria-label={t("协议")}>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value={ALL}>{t("全部协议")}</SelectItem>
                {PROTOCOLS.map((p) => (
                  <SelectItem key={p.value} value={p.value}>
                    {p.label}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            {(tags.data?.length ?? 0) > 0 && (
              <Select
                value={tag}
                onValueChange={(v) => list.setParam("tag", v, ALL)}
              >
                <SelectTrigger className="sm:w-36" aria-label={t("标签")}>
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value={ALL}>{t("全部标签")}</SelectItem>
                  {tags.data!.filter((t) => t && t !== "-").map((t) => (
                    <SelectItem key={t} value={t}>
                      {t}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            )}
          </>
        }
      />
      {nativeOf && <NativeAccessDialog asset={nativeOf} onOpenChange={(o) => !o && setNativeOf(null)} />}
      {native && <NativeClientDialog asset={native} onOpenChange={(o) => !o && setNative(null)} />}
    </div>
  )
}
