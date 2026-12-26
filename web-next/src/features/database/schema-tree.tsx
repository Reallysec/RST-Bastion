// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { useEffect, useState } from "react"
import { ChevronRightIcon, DatabaseIcon, KeyIcon, RefreshCwIcon, TableIcon } from "lucide-react"

import { SearchInput } from "@/components/search-input"
import { Button } from "@/components/ui/button"
import { Spinner } from "@/components/ui/spinner"
import { t } from "@/lib/i18n"
import type { Entry, Reply } from "./db-api"

type Browse = (req: { level: string; namespace?: string; table?: string; pattern?: string }) => Promise<Reply>

const quoteIdent = (protocol: string, s: string) => (protocol === "mysql" ? "`" + s.replace(/`/g, "``") + "`" : `"${s.replace(/"/g, '""')}"`)

/** 一个可以展开的节点：展开时才加载下一层 */
function Node({
  label,
  type,
  icon,
  load,
  onPick,
  depth,
  children,
}: {
  label: string
  type?: string
  icon: React.ReactNode
  load?: () => Promise<Entry[]>
  onPick?: () => void
  depth: number
  children?: (e: Entry) => React.ReactNode
}) {
  const [open, setOpen] = useState(false)
  const [items, setItems] = useState<Entry[] | null>(null)
  const [error, setError] = useState("")
  const toggle = () => {
    if (!load) return
    const next = !open
    setOpen(next)
    if (next && items === null) {
      load()
        .then(setItems)
        .catch((e: unknown) => setError(e instanceof Error ? e.message : String(e)))
    }
  }
  return (
    <li role="treeitem" aria-expanded={load ? open : undefined} aria-label={label}>
      <div className="hover:bg-accent group flex items-center gap-1 rounded pr-1 text-xs" style={{ paddingLeft: depth * 12 }}>
        {load ? (
          <button type="button" className="text-muted-foreground p-0.5" onClick={toggle} aria-label={open ? t("收起") : t("展开")}>
            <ChevronRightIcon className={`size-3.5 transition-transform ${open ? "rotate-90" : ""}`} aria-hidden="true" />
          </button>
        ) : (
          <span className="w-4.5" />
        )}
        <button type="button" className="flex min-w-0 flex-1 items-center gap-1.5 py-1 text-left" onClick={onPick ?? toggle} title={type ? `${label} (${type})` : label}>
          {icon}
          <span className="truncate">{label}</span>
          {type && <span className="text-muted-foreground ml-auto shrink-0 truncate font-mono text-[11px]">{type}</span>}
        </button>
      </div>
      {open && (
        <ul role="group">
          {error && <li className="text-destructive px-2 py-1 text-xs" style={{ paddingLeft: depth * 12 + 20 }}>{error}</li>}
          {items === null && !error && (
            <li style={{ paddingLeft: depth * 12 + 20 }} className="py-1">
              <Spinner className="size-3" />
            </li>
          )}
          {items?.map((e) => <Fragment key={e.name}>{children?.(e)}</Fragment>)}
        </ul>
      )}
    </li>
  )
}

function Fragment({ children }: { children: React.ReactNode }) {
  return <>{children}</>
}

/** SQL 库表结构：MySQL 为 库 → 表 → 列，PostgreSQL 为 模式 → 表 → 列（切换库在顶栏）。点表名填入查询语句。 */
export function SqlSchemaTree({ protocol, browse, onPick, version }: { protocol: string; browse: Browse; onPick: (sql: string) => void; version: number }) {
  const [roots, setRoots] = useState<Entry[] | null>(null)
  const [error, setError] = useState("")
  const [reload, setReload] = useState(0)
  const entries = async (req: Parameters<Browse>[0]) => {
    const r = await browse(req)
    if (r.error) throw new Error(r.error)
    return r.entries ?? []
  }
  useEffect(() => {
    let alive = true
    setRoots(null)
    setError("")
    entries({ level: "namespaces" })
      .then((e) => alive && setRoots(e))
      .catch((e: unknown) => alive && setError(e instanceof Error ? e.message : String(e)))
    return () => {
      alive = false
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [reload, version])

  const q = (s: string) => quoteIdent(protocol, s)
  return (
    <div className="flex min-h-0 flex-1 flex-col gap-1">
      <div className="flex items-center justify-between px-2">
        <span className="text-muted-foreground text-xs font-medium">{protocol === "mysql" ? t("数据库") : t("模式")}</span>
        <Button size="icon-xs" variant="ghost" aria-label={t("刷新")} onClick={() => setReload((n) => n + 1)}>
          <RefreshCwIcon aria-hidden="true" />
        </Button>
      </div>
      <ul role="tree" aria-label={t("库表结构")} className="min-h-0 flex-1 overflow-auto px-1">
        {error && <li className="text-destructive px-2 text-xs">{error}</li>}
        {roots === null && !error && (
          <li className="px-2">
            <Spinner className="size-4" />
          </li>
        )}
        {roots?.map((ns) => (
          <Node
            key={ns.name}
            label={ns.name}
            icon={<DatabaseIcon className="text-muted-foreground size-3.5 shrink-0" aria-hidden="true" />}
            depth={0}
            load={() => entries({ level: "tables", namespace: ns.name })}
          >
            {(tb) => (
              <Node
                label={tb.name}
                icon={<TableIcon className="text-muted-foreground size-3.5 shrink-0" aria-hidden="true" />}
                depth={1}
                onPick={() => onPick(`SELECT * FROM ${q(ns.name)}.${q(tb.name)} LIMIT 100;`)}
                load={() => entries({ level: "columns", namespace: ns.name, table: tb.name })}
              >
                {(col) => <Node label={col.name} type={col.type} icon={<span className="size-3.5" />} depth={2} />}
              </Node>
            )}
          </Node>
        ))}
      </ul>
    </div>
  )
}

const REDIS_READ: Record<string, string> = {
  string: "GET",
  hash: "HGETALL",
  list: "LRANGE {key} 0 99",
  set: "SSCAN {key} 0 COUNT 100",
  zset: "ZRANGE {key} 0 99 WITHSCORES",
  stream: "XRANGE {key} - + COUNT 100",
}
const redisArg = (s: string) => (/^[^\s"'\\]+$/.test(s) ? s : JSON.stringify(s))

/** Redis 键浏览：按模式 SCAN（最多 500 个），点键名填入读取命令 */
export function RedisKeyBrowser({ browse, onPick, version }: { browse: Browse; onPick: (cmd: string) => void; version: number }) {
  const [pattern, setPattern] = useState("*")
  const [keys, setKeys] = useState<Entry[] | null>(null)
  const [error, setError] = useState("")
  const [reload, setReload] = useState(0)
  useEffect(() => {
    let alive = true
    setKeys(null)
    setError("")
    const timer = window.setTimeout(() => {
      browse({ level: "keys", pattern: pattern || "*" })
        .then((r) => {
          if (!alive) return
          if (r.error) setError(r.error)
          else setKeys(r.entries ?? [])
        })
        .catch((e: unknown) => alive && setError(e instanceof Error ? e.message : String(e)))
    }, 300)
    return () => {
      alive = false
      window.clearTimeout(timer)
    }
  }, [pattern, reload, version, browse])

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-2">
      <div className="flex items-center gap-1 px-2">
        <SearchInput value={pattern} onChange={setPattern} placeholder={t("键名模式，如 user:*")} />
        <Button size="icon-xs" variant="ghost" aria-label={t("刷新")} onClick={() => setReload((n) => n + 1)}>
          <RefreshCwIcon aria-hidden="true" />
        </Button>
      </div>
      <ul aria-label={t("键")} className="min-h-0 flex-1 overflow-auto px-1">
        {error && <li className="text-destructive px-2 text-xs">{error}</li>}
        {keys === null && !error && (
          <li className="px-2">
            <Spinner className="size-4" />
          </li>
        )}
        {keys?.length === 0 && <li className="text-muted-foreground px-2 text-xs">{t("没有匹配的键")}</li>}
        {keys?.map((k) => (
          <li key={k.name}>
            <button
              type="button"
              className="hover:bg-accent flex w-full items-center gap-1.5 rounded px-2 py-1 text-left text-xs"
              onClick={() => {
                const tpl = REDIS_READ[k.type ?? ""] ?? "TYPE"
                onPick(tpl.includes("{key}") ? tpl.replace("{key}", redisArg(k.name)) : `${tpl} ${redisArg(k.name)}`)
              }}
            >
              <KeyIcon className="text-muted-foreground size-3.5 shrink-0" aria-hidden="true" />
              <span className="truncate font-mono">{k.name}</span>
              <span className="text-muted-foreground ml-auto shrink-0 text-[11px]">{k.type}</span>
            </button>
          </li>
        ))}
      </ul>
    </div>
  )
}
