// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { useEffect, useState } from "react"
import { useSearchParams } from "react-router"

import { useDebouncedValue } from "./use-debounced-value"

/**
 * 把列表筛选放进地址栏。刷新后搜索还在；从有筛选退回没有筛选时，浏览器后退能回到刚才的条件。
 * 连续修改同一条搜索词用 replace，避免每个字都占一条历史。
 */
export function useListQuery(textKey: string) {
  const [params, setParams] = useSearchParams()
  const urlText = params.get(textKey) ?? ""
  const [draft, setDraft] = useState(urlText)
  const [seenUrl, setSeenUrl] = useState(urlText)
  // 后退改了地址时，在效果运行前把输入框改过来，否则防抖里的旧词会把地址写回去。
  if (urlText !== seenUrl) {
    setSeenUrl(urlText)
    setDraft(urlText)
  }
  const debounced = useDebouncedValue(draft, 300)
  // 输入框已经和地址一致时（包括刚后退回来），立刻用地址里的词，不再等防抖。
  const committed = draft === urlText ? urlText : debounced

  useEffect(() => {
    // 地址来自后退时，输入框会先被改成地址里的词，防抖值还是旧的。这时不能把旧词写回地址。
    if (committed !== draft || committed === urlText) return
    const editing = urlText !== "" && committed !== ""
    setParams(
      (prev) => {
        const next = new URLSearchParams(prev)
        if (committed) next.set(textKey, committed)
        else next.delete(textKey)
        return next
      },
      { replace: editing },
    )
  }, [committed, draft, urlText, textKey, setParams])

  function setParam(key: string, value: string, empty = "") {
    setParams(
      (prev) => {
        const next = new URLSearchParams(prev)
        if (!value || value === empty) next.delete(key)
        else next.set(key, value)
        return next
      },
      { replace: false },
    )
  }

  return { draft, setDraft, committed, params, setParam }
}
