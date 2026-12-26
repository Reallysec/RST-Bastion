// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { useState } from "react"
import { ChevronRightIcon } from "lucide-react"
import { cn } from "cn"

import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { t } from "@/lib/i18n"
import type { RoleMenuRef, TreeMenu } from "./identity-api"

/** 节点下的全部叶子；叶子本身返回自己 */
function leavesOf(node: TreeMenu): string[] {
  if (!node.children?.length) return [node.key]
  return node.children.flatMap(leavesOf)
}

function find(nodes: TreeMenu[], key: string): TreeMenu | undefined {
  for (const n of nodes) {
    if (n.key === key) return n
    const hit = n.children && find(n.children, key)
    if (hit) return hit
  }
  return undefined
}

function stateOf(node: TreeMenu, checked: Set<string>): boolean | "indeterminate" {
  const leaves = leavesOf(node)
  const n = leaves.filter((k) => checked.has(k)).length
  return n === 0 ? false : n === leaves.length ? true : "indeterminate"
}

/** 后端存的 checked=true 节点 → 勾选的叶子集合 */
export function leavesFromRefs(tree: TreeMenu[], refs: RoleMenuRef[]): Set<string> {
  const out = new Set<string>()
  const listed = new Set(refs.map((r) => r.menuId))
  const hasListedDescendant = (n: TreeMenu): boolean =>
    !!n.children?.some((c) => listed.has(c.key) || hasListedDescendant(c))
  for (const r of refs) {
    const node = find(tree, r.menuId)
    if (!node) continue
    if (!node.children?.length) out.add(node.key)
    // 旧数据/内置角色只存了父节点（checked=true）而没有列出子节点时，按整棵子树处理
    else if (r.checked && !hasListedDescendant(node)) leavesOf(node).forEach((k) => out.add(k))
  }
  return out
}

/**
 * 勾选的叶子集合 → 提交给后端的菜单列表：全选的节点 checked=true，半选的祖先 checked=false。
 * 两者都会成为角色的菜单（半选的父菜单提供列表页等基础接口权限），与旧版前端的约定一致。
 */
export function refsFromLeaves(tree: TreeMenu[], checked: Set<string>): RoleMenuRef[] {
  const out: RoleMenuRef[] = []
  const walk = (nodes: TreeMenu[]) => {
    for (const n of nodes) {
      const s = stateOf(n, checked)
      if (s === false) continue
      out.push({ menuId: n.key, checked: s === true })
      if (n.children?.length) walk(n.children)
    }
  }
  walk(tree)
  return out
}

function MenuNode({
  node,
  depth,
  checked,
  onChange,
  disabled,
}: {
  node: TreeMenu
  depth: number
  checked: Set<string>
  onChange: (next: Set<string>) => void
  disabled?: boolean
}) {
  const [open, setOpen] = useState(depth === 0)
  const hasChildren = !!node.children?.length
  const state = stateOf(node, checked)
  const toggle = () => {
    const next = new Set(checked)
    const leaves = leavesOf(node)
    if (state === true) leaves.forEach((k) => next.delete(k))
    else leaves.forEach((k) => next.add(k))
    onChange(next)
  }

  return (
    <li>
      <div className="hover:bg-muted/60 flex items-center gap-1.5 rounded-md py-1 pr-2 transition-colors" style={{ paddingLeft: depth * 20 }}>
        {hasChildren ? (
          <Button
            type="button"
            size="icon-xs"
            variant="ghost"
            aria-label={open ? t("收起 {name}", { name: t(node.title) }) : t("展开 {name}", { name: t(node.title) })}
            aria-expanded={open}
            onClick={() => setOpen((o) => !o)}
          >
            <ChevronRightIcon className={cn("transition-transform duration-200", open && "rotate-90")} aria-hidden="true" />
          </Button>
        ) : (
          <span className="size-6 shrink-0" />
        )}
        <label className="flex flex-1 cursor-pointer items-center gap-2 text-sm">
          <Checkbox checked={state} onCheckedChange={toggle} disabled={disabled} />
          <span className={cn(depth === 0 && "font-medium")}>{t(node.title)}</span>
        </label>
      </div>
      {hasChildren && open && (
        <ul>
          {node.children!.map((c) => (
            <MenuNode key={c.key} node={c} depth={depth + 1} checked={checked} onChange={onChange} disabled={disabled} />
          ))}
        </ul>
      )}
    </li>
  )
}

export function MenuTree({
  tree,
  checked,
  onChange,
  disabled,
}: {
  tree: TreeMenu[]
  checked: Set<string>
  onChange: (next: Set<string>) => void
  disabled?: boolean
}) {
  return (
    <ul aria-label={t("菜单权限")} className="flex flex-col">
      {tree.map((n) => (
        <MenuNode key={n.key} node={n} depth={0} checked={checked} onChange={onChange} disabled={disabled} />
      ))}
    </ul>
  )
}
