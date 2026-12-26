// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { useMemo, useState } from "react"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { ChevronRightIcon, FolderIcon, FolderTreeIcon, MoreHorizontalIcon, PlusIcon } from "lucide-react"
import { toast } from "sonner"

import { ConfirmDialog } from "@/components/confirm-dialog"
import { Frame, FramePanel } from "@/components/reui/frame"
import { Button } from "@/components/ui/button"
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from "@/components/ui/dropdown-menu"
import { Field, FieldGroup, FieldLabel } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Skeleton } from "@/components/ui/skeleton"
import { Spinner } from "@/components/ui/spinner"
import { useAuth } from "@/features/auth/auth-context"
import { t } from "@/lib/i18n"
import { cn } from "@/lib/utils"
import { nodeApi, type NodeView } from "./asset-api"

const ROOT = "__root__"

type Editing = { kind: "create"; parentId: string } | { kind: "edit"; node: NodeView }

function NodeDialog({ editing, nodes, onOpenChange }: { editing: Editing; nodes: NodeView[]; onOpenChange: (o: boolean) => void }) {
  const queryClient = useQueryClient()
  const isEdit = editing.kind === "edit"
  const [name, setName] = useState(isEdit ? editing.node.name : "")
  const [parentId, setParentId] = useState(isEdit ? editing.node.parentId : editing.parentId)

  // 编辑时不能选自己和自己的子孙作为上级
  const parents = useMemo(() => {
    if (!isEdit) return nodes
    const self = editing.node
    return nodes.filter((n) => n.id !== self.id && !n.path.startsWith(`${self.path} / `))
  }, [isEdit, editing, nodes])

  const save = useMutation({
    mutationFn: () => (isEdit ? nodeApi.update(editing.node.id, { name, parentId }) : nodeApi.create({ name, parentId })),
    onSuccess: () => {
      toast.success(isEdit ? t("节点已更新") : t("节点已创建"))
      void queryClient.invalidateQueries({ queryKey: ["asset-nodes"] })
      onOpenChange(false)
    },
    onError: (e) => toast.error(e instanceof Error ? e.message : t("保存失败")),
  })

  return (
    <Dialog open onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-sm">
        <DialogHeader>
          <DialogTitle>{isEdit ? t("编辑节点") : t("新建节点")}</DialogTitle>
          <DialogDescription>{t("节点用于给资产分组；按节点授权时，节点及其子节点下的全部资产都包含在内。")}</DialogDescription>
        </DialogHeader>
        <form
          id="node-form"
          onSubmit={(e) => {
            e.preventDefault()
            if (name.trim()) save.mutate()
          }}
        >
          <FieldGroup className="gap-4">
            <Field>
              <FieldLabel htmlFor="node-name">{t("名称")}</FieldLabel>
              <Input id="node-name" autoFocus value={name} onChange={(e) => setName(e.target.value)} />
            </Field>
            <Field>
              <FieldLabel htmlFor="node-parent">{t("上级节点")}</FieldLabel>
              <Select value={parentId || ROOT} onValueChange={(v) => setParentId(v === ROOT ? "" : v)}>
                <SelectTrigger id="node-parent" className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value={ROOT}>{t("（顶级）")}</SelectItem>
                  {parents.map((n) => (
                    <SelectItem key={n.id} value={n.id}>
                      {n.path}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </Field>
          </FieldGroup>
        </form>
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            {t("取消")}
          </Button>
          <Button type="submit" form="node-form" disabled={!name.trim() || save.isPending}>
            {save.isPending && <Spinner />}
            {t("保存")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  )
}

/** 资产节点树：选中节点后资产列表只显示该节点（含子节点）下的资产 */
export function NodeTreePanel({ selected, onSelect, className }: { selected: string; onSelect: (id: string) => void; className?: string }) {
  const queryClient = useQueryClient()
  const { can } = useAuth()
  const canEdit = can("asset-node")
  const tree = useQuery({ queryKey: ["asset-nodes"], queryFn: nodeApi.tree })
  const nodes = useMemo(() => tree.data ?? [], [tree.data])
  const [collapsed, setCollapsed] = useState<Set<string>>(new Set())
  const [editing, setEditing] = useState<Editing | null>(null)
  const [pendingDelete, setPendingDelete] = useState<NodeView | null>(null)

  const hasChildren = useMemo(() => new Set(nodes.map((n) => n.parentId).filter(Boolean)), [nodes])
  const byId = useMemo(() => new Map(nodes.map((n) => [n.id, n])), [nodes])
  const visible = nodes.filter((n) => {
    for (let p = n.parentId; p; p = byId.get(p)?.parentId ?? "") if (collapsed.has(p)) return false
    return true
  })
  const depth = (n: NodeView) => n.path.split(" / ").length - 1

  const remove = useMutation({
    mutationFn: (n: NodeView) => nodeApi.remove(n.id),
    onSuccess: (_, n) => {
      toast.success(t("节点已删除"))
      setPendingDelete(null)
      if (selected === n.id) onSelect("")
      void queryClient.invalidateQueries({ queryKey: ["asset-nodes"] })
      void queryClient.invalidateQueries({ queryKey: ["assets"] })
    },
    onError: (e) => toast.error(e instanceof Error ? e.message : t("删除失败")),
  })

  const toggle = (id: string) =>
    setCollapsed((s) => {
      const next = new Set(s)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })

  return (
    <Frame className={className}>
      <FramePanel className="flex flex-col gap-2 p-2">
        <div className="flex items-center justify-between px-1">
          <span className="text-muted-foreground text-xs font-medium">{t("资产节点")}</span>
          {canEdit && (
            <Button size="icon-sm" variant="ghost" aria-label={t("新建顶级节点")} onClick={() => setEditing({ kind: "create", parentId: "" })}>
              <PlusIcon aria-hidden="true" />
            </Button>
          )}
        </div>
        <button
          type="button"
          onClick={() => onSelect("")}
          className={cn(
            "hover:bg-accent flex items-center gap-2 rounded-md px-2 py-1.5 text-left text-sm transition-colors",
            selected === "" && "bg-accent font-medium"
          )}
        >
          <FolderTreeIcon className="text-muted-foreground size-4" aria-hidden="true" />
          {t("全部资产")}
        </button>
        {tree.isLoading ? (
          <Skeleton className="h-20 w-full" />
        ) : (
          <ul className="flex flex-col">
            {visible.map((n) => (
              <li key={n.id} className="group flex items-center" style={{ paddingLeft: depth(n) * 14 }}>
                <button
                  type="button"
                  aria-label={collapsed.has(n.id) ? t("展开 {name}", { name: n.name }) : t("折叠 {name}", { name: n.name })}
                  className={cn("text-muted-foreground flex size-5 shrink-0 items-center justify-center", !hasChildren.has(n.id) && "invisible")}
                  onClick={() => toggle(n.id)}
                >
                  <ChevronRightIcon className={cn("size-3.5 transition-transform", !collapsed.has(n.id) && "rotate-90")} aria-hidden="true" />
                </button>
                <button
                  type="button"
                  onClick={() => onSelect(n.id)}
                  className={cn(
                    "hover:bg-accent flex min-w-0 flex-1 items-center gap-2 rounded-md px-1.5 py-1.5 text-left text-sm transition-colors",
                    selected === n.id && "bg-accent font-medium"
                  )}
                  title={n.path}
                >
                  <FolderIcon className="text-muted-foreground size-4 shrink-0" aria-hidden="true" />
                  <span className="truncate">{n.name}</span>
                  <span className="text-muted-foreground ml-auto text-xs tabular-nums">{n.assetCount}</span>
                </button>
                {canEdit && (
                  <DropdownMenu>
                    <DropdownMenuTrigger asChild>
                      <Button size="icon-sm" variant="ghost" className="shrink-0 opacity-0 group-hover:opacity-100 focus-visible:opacity-100" aria-label={t("{name} 的操作", { name: n.name })}>
                        <MoreHorizontalIcon aria-hidden="true" />
                      </Button>
                    </DropdownMenuTrigger>
                    <DropdownMenuContent align="end">
                      <DropdownMenuItem onSelect={() => setEditing({ kind: "create", parentId: n.id })}>{t("新建子节点")}</DropdownMenuItem>
                      <DropdownMenuItem onSelect={() => setEditing({ kind: "edit", node: n })}>{t("重命名 / 移动")}</DropdownMenuItem>
                      <DropdownMenuItem variant="destructive" onSelect={() => setPendingDelete(n)}>
                        {t("删除")}
                      </DropdownMenuItem>
                    </DropdownMenuContent>
                  </DropdownMenu>
                )}
              </li>
            ))}
            {nodes.length === 0 && <li className="text-muted-foreground px-2 py-1.5 text-xs">{t("还没有节点")}</li>}
          </ul>
        )}
      </FramePanel>
      {editing && (
        <NodeDialog
          key={editing.kind === "edit" ? editing.node.id : `new-${editing.parentId}`}
          editing={editing}
          nodes={nodes}
          onOpenChange={(o) => !o && setEditing(null)}
        />
      )}
      <ConfirmDialog
        open={pendingDelete !== null}
        onOpenChange={(o) => !o && setPendingDelete(null)}
        title={t("删除节点")}
        description={t("确定删除「{path}」及其全部子节点？资产不会被删除，但按这些节点做的授权会一并删除。", { path: pendingDelete?.path ?? "" })}
        confirmText={t("删除")}
        pending={remove.isPending}
        onConfirm={() => pendingDelete && remove.mutate(pendingDelete)}
      />
    </Frame>
  )
}
