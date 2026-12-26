// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { useState } from "react"
import { keepPreviousData, useQuery, type QueryKey } from "@tanstack/react-query"
import type { PaginationState, RowSelectionState, SortingState, Updater } from "@tanstack/react-table"

import type { Page } from "./api"

export type GridFetchParams = {
  pageIndex: number
  pageSize: number
  field?: string
  order?: "ascend" | "descend"
}

/**
 * 服务端分页表格的通用状态：分页、排序（映射到后端白名单字段）、行选择与查询。
 * 筛选条件放进 key，变化时调用 resetPage() 回到第一页。
 */
export function useServerGrid<T>(options: {
  key: QueryKey
  fetch: (params: GridFetchParams, signal: AbortSignal) => Promise<Page<T>>
  sortFields?: Record<string, string>
  pageSize?: number
  /** 自动刷新间隔（毫秒），用于在线会话等实时数据 */
  refetchInterval?: number
}) {
  const [pagination, setPagination] = useState<PaginationState>({ pageIndex: 0, pageSize: options.pageSize ?? 10 })
  const [sorting, setSorting] = useState<SortingState>([])
  const [rowSelection, setRowSelection] = useState<RowSelectionState>({})
  const sort = sorting[0]
  const field = sort ? options.sortFields?.[sort.id] : undefined
  const order = field ? (sort?.desc ? "descend" : "ascend") : undefined

  const query = useQuery({
    queryKey: [...options.key, pagination, field, order],
    queryFn: ({ signal }) =>
      options.fetch({ pageIndex: pagination.pageIndex + 1, pageSize: pagination.pageSize, field, order }, signal),
    placeholderData: keepPreviousData,
    refetchInterval: options.refetchInterval,
  })

  const rows = query.data?.items ?? []
  const total = query.data?.total ?? 0

  // 删光最后一页后退回到实际存在的最后一页，否则停在空页上像是数据丢了
  const lastPage = Math.max(0, Math.ceil(total / pagination.pageSize) - 1)
  if (query.data && !query.isPlaceholderData && pagination.pageIndex > lastPage) {
    setPagination((p) => ({ ...p, pageIndex: lastPage }))
  }

  return {
    query,
    rows,
    total,
    isLoading: query.isLoading || (query.isFetching && rows.length === 0),
    rowSelection,
    setRowSelection,
    selected: (getId: (row: T) => string) => rows.filter((r) => rowSelection[getId(r)]),
    resetPage: () => setPagination((p) => (p.pageIndex === 0 ? p : { ...p, pageIndex: 0 })),
    /** 直接展开到 useTable 的参数 */
    tableOptions: {
      rowCount: total,
      state: { pagination, sorting, rowSelection },
      manualPagination: true as const,
      manualSorting: true as const,
      onRowSelectionChange: setRowSelection,
      onPaginationChange: setPagination,
      onSortingChange: (updater: Updater<SortingState>) => {
        setSorting(updater)
        setPagination((p) => ({ ...p, pageIndex: 0 }))
      },
    },
  }
}
