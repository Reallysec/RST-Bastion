// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import type { DataGridI18nOverrides } from "@/components/reui/data-grid/data-grid-i18n"
import { lang } from "@/lib/i18n"

// ReUI data-grid 文案，所有表格共用；英文界面用组件自带的英文文案
const zh: DataGridI18nOverrides = {
  labels: {
    sortAscending: "升序",
    sortDescending: "降序",
    pinColumnStart: "固定到左侧",
    pinColumnEnd: "固定到右侧",
    moveColumnStart: "左移",
    moveColumnEnd: "右移",
    columnsMenu: "列",
    unpinColumn: (title) => `取消固定 ${title}`,
    toggleColumns: "显示列",
    rowCreate: "新增一行",
    pinRow: "固定行",
    unpinRow: "取消固定行",
    selectRow: "选择行",
    selectAll: "全选",
    expandRow: "展开",
    collapseRow: "收起",
    dragToReorder: "拖动排序",
    dragToReorderRow: "拖动排序",
    reorderingUnavailable: "当前不可排序",
    loading: "加载中…",
    empty: "暂无数据",
    allRowsLoaded: "已加载全部",
    rowsPerPage: "每页",
    paginationInfo: ({ from, to, count }) => `第 ${from}-${to} 条，共 ${count} 条`,
    previousPage: "上一页",
    nextPage: "下一页",
    goToPage: (page) => `第 ${page} 页`,
    paginationEllipsis: "…",
    filterSelectedCount: (count) => `已选 ${count} 项`,
    filterNoResults: "无匹配结果",
    filterClear: "清除筛选",
  },
}

export const dataGridZh: DataGridI18nOverrides = lang === "en" ? {} : zh
