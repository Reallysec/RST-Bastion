// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import type { ReactNode } from "react"
import type { Table } from "@tanstack/react-table"
import { AlertCircleIcon } from "lucide-react"

import { Alert, AlertAction, AlertDescription } from "@/components/reui/alert"
import { DataGrid, DataGridContainer, type DataGridFeatures } from "@/components/reui/data-grid/data-grid"
import { DataGridPagination } from "@/components/reui/data-grid/data-grid-pagination"
import { DataGridScrollArea } from "@/components/reui/data-grid/data-grid-scroll-area"
import { DataGridTable } from "@/components/reui/data-grid/data-grid-table"
import { Frame, FramePanel } from "@/components/reui/frame"
import { Button } from "@/components/ui/button"
import { dataGridZh } from "@/lib/data-grid-i18n"
import { t } from "@/lib/i18n"

type Props<T extends object> = {
  table: Table<DataGridFeatures, T>
  total: number
  isLoading: boolean
  error?: unknown
  onRetry?: () => void
  emptyMessage: string
  toolbar?: ReactNode
}

/** 表格管理页的标准容器：一个 Frame 内放工具栏、表格（含加载/空/错误状态）与分页 */
export function GridPanel<T extends object>({ table, total, isLoading, error, onRetry, emptyMessage, toolbar }: Props<T>) {
  return (
    <Frame>
      <FramePanel className="flex flex-col gap-4">
        {toolbar && <div className="flex flex-col gap-2 sm:flex-row sm:items-center">{toolbar}</div>}
        {error ? (
          <Alert variant="destructive">
            <AlertCircleIcon aria-hidden="true" />
            <AlertDescription>{error instanceof Error ? error.message : t("加载失败")}</AlertDescription>
            {onRetry && (
              <AlertAction>
                <Button size="sm" variant="outline" onClick={onRetry}>
                  {t("重试")}
                </Button>
              </AlertAction>
            )}
          </Alert>
        ) : (
          <DataGrid
            table={table}
            recordCount={total}
            isLoading={isLoading}
            emptyMessage={emptyMessage}
            i18n={dataGridZh}
            tableLayout={{ headerSticky: true }}
          >
            <div className="flex w-full flex-col gap-2.5">
              <DataGridContainer>
                <DataGridScrollArea>
                  <DataGridTable />
                </DataGridScrollArea>
              </DataGridContainer>
              <DataGridPagination />
            </div>
          </DataGrid>
        )}
      </FramePanel>
    </Frame>
  )
}
