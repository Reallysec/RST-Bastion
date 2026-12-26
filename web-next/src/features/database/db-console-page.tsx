// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { useCallback, useEffect, useRef, useState } from "react"
import { useSearchParams } from "react-router"
import { EraserIcon, HistoryIcon, PlayIcon, PlugIcon, RefreshCwIcon, SquareIcon } from "lucide-react"

import { SessionWatermark } from "@/components/session-watermark"
import { Alert, AlertAction, AlertDescription } from "@/components/reui/alert"
import { Badge } from "@/components/reui/badge"
import { Button } from "@/components/ui/button"
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuSeparator, DropdownMenuTrigger } from "@/components/ui/dropdown-menu"
import { InputGroup, InputGroupAddon, InputGroupInput, InputGroupText } from "@/components/ui/input-group"
import { Input } from "@/components/ui/input"
import { Textarea } from "@/components/ui/textarea"
import { AccountPicker, useAccountChoice } from "@/features/access/account-picker"
import { useAuth } from "@/features/auth/auth-context"
import { cancelUnusedSession } from "@/features/access/session-api"
import { t, translateMessage } from "@/lib/i18n"
import { wsUrl } from "@/lib/ws"
import { DB_MSG, dbApi, type ConnectedInfo, type DbSession, type Reply, type Result, type ReviewPending } from "./db-api"
import { NativeAccessDialog } from "./native-access-dialog"
import { ResultView } from "./result-view"
import { RedisKeyBrowser, SqlSchemaTree } from "./schema-tree"

type Status = "connecting" | "connected" | "closed"
type Request = { op: string; sql?: string; maxRows?: number; timeout?: number; database?: string; index?: number; level?: string; namespace?: string; table?: string; pattern?: string }

const STATUS_BADGE: Record<Status, { label: string; variant: "info-light" | "success-light" | "destructive-light" }> = {
  connecting: { label: t("连接中"), variant: "info-light" },
  connected: { label: t("已连接"), variant: "success-light" },
  closed: { label: t("已断开"), variant: "destructive-light" },
}

const HISTORY_MAX = 50

/** 执行过的语句，按用户和资产保存在本机浏览器里（同一浏览器上的其他用户看不到） */
function useHistory(assetId: string) {
  const { user } = useAuth()
  const key = `db-history:${user?.id ?? ""}:${assetId}`
  const [items, setItems] = useState<string[]>(() => {
    // 早期版本只按资产保存，换成按用户保存后删掉
    localStorage.removeItem(`db-history:${assetId}`)
    try {
      const v = JSON.parse(localStorage.getItem(key) ?? "[]") as unknown
      return Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : []
    } catch {
      return []
    }
  })
  const push = (s: string) =>
    setItems((prev) => {
      const next = [s, ...prev.filter((x) => x !== s)].slice(0, HISTORY_MAX)
      localStorage.setItem(key, JSON.stringify(next))
      return next
    })
  const clear = () => {
    localStorage.removeItem(key)
    setItems([])
  }
  return { items, push, clear }
}

/**
 * 数据库会话的 WebSocket：浏览器只发语句，凭证留在服务端。
 * 请求带递增 id，回复按 id 交回对应的 Promise。
 */
function useDbSocket(assetId: string, accountId: string | undefined, attempt: number) {
  const [status, setStatus] = useState<Status>("connecting")
  const [info, setInfo] = useState<ConnectedInfo | null>(null)
  const [session, setSession] = useState<DbSession | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [review, setReview] = useState<ReviewPending | null>(null)
  const wsRef = useRef<WebSocket | null>(null)
  const pending = useRef(new Map<number, (r: Reply) => void>())
  const seq = useRef(0)

  useEffect(() => {
    if (accountId === undefined) return
    let ws: WebSocket | undefined
    let ping: number | undefined
    let disposed = false
    let connected = false
    let announced = false
    let sessionId = ""
    const waiting = pending.current
    // 只显示第一个原因：服务端先发关闭原因，随后 WebSocket 的 onclose 不再覆盖它
    const fail = (msg: string) => {
      if (disposed || announced) return
      announced = true
      setError(msg)
      setStatus("closed")
      setReview(null)
      for (const resolve of waiting.values()) resolve({ id: 0, error: msg })
      waiting.clear()
    }
    setStatus("connecting")
    setInfo(null)
    const start = assetId ? dbApi.createSession(assetId, accountId) : Promise.reject(new Error(t("缺少资产参数，请从资产列表重新打开")))
    start
      .then((s) => {
        sessionId = s.id
        if (disposed) {
          cancelUnusedSession(s.id)
          return
        }
        setSession(s)
        ws = new WebSocket(wsUrl(`/worker/db/sessions/${s.id}/ws`))
        wsRef.current = ws
        ws.onopen = () => {
          ping = window.setInterval(() => ws?.send(DB_MSG.Ping), 10_000)
        }
        ws.onmessage = (e: MessageEvent<string>) => {
          const type = e.data.charAt(0)
          const body = e.data.slice(1)
          if (type === DB_MSG.Connected) {
            connected = true
            setInfo(JSON.parse(body) as ConnectedInfo)
            setStatus("connected")
            setError(null)
          } else if (type === DB_MSG.Reply) {
            const r = JSON.parse(body) as Reply
            setReview((cur) => (cur?.id === r.id ? null : cur))
            waiting.get(r.id)?.(r)
            waiting.delete(r.id)
          } else if (type === DB_MSG.Review) {
            setReview(JSON.parse(body) as ReviewPending)
          } else if (type === DB_MSG.Closed) {
            fail(translateMessage(body) || t("连接已关闭。"))
            ws?.close()
          }
        }
        ws.onclose = () => {
          window.clearInterval(ping)
          fail(t("连接已关闭。"))
        }
      })
      .catch((e: unknown) => fail(t("创建会话失败：{message}", { message: e instanceof Error ? e.message : String(e) })))

    const onBeforeUnload = () => {
      if (sessionId && !connected) cancelUnusedSession(sessionId)
    }
    window.addEventListener("beforeunload", onBeforeUnload)
    return () => {
      disposed = true
      window.removeEventListener("beforeunload", onBeforeUnload)
      if (sessionId && !connected) cancelUnusedSession(sessionId)
      window.clearInterval(ping)
      if (ws) {
        ws.onmessage = null
        ws.onclose = null
        ws.close()
      }
      wsRef.current = null
    }
  }, [assetId, accountId, attempt])

  const send = useCallback((req: Request) => {
    const ws = wsRef.current
    if (!ws || ws.readyState !== WebSocket.OPEN) return Promise.resolve<Reply>({ id: 0, error: t("连接已关闭。") })
    const id = ++seq.current
    return new Promise<Reply>((resolve) => {
      pending.current.set(id, resolve)
      ws.send(DB_MSG.Reply + JSON.stringify({ id, ...req }))
    })
  }, [])
  const cancel = useCallback(() => wsRef.current?.send(DB_MSG.Reply + JSON.stringify({ id: 0, op: "cancel" })), [])

  return { status, info, session, error, review, send, cancel }
}

/** 网页 SQL / Redis 客户端：左侧结构，右侧编辑器与结果 */
export function DbConsolePage() {
  const [params] = useSearchParams()
  const assetId = params.get("assetId") ?? ""
  const name = params.get("name") ?? ""
  const protocol = params.get("protocol") ?? ""
  const [attempt, setAttempt] = useState(0)
  const { accountId, needPick, options, choose } = useAccountChoice(assetId)
  const { status, info, session, error, review, send, cancel } = useDbSocket(assetId, accountId, attempt)
  const [nativeOpen, setNativeOpen] = useState(false)
  const isRedis = (info?.protocol ?? protocol) === "redis"

  useEffect(() => {
    document.title = name ? t("{name} - 数据库", { name }) : t("数据库")
  }, [name])

  const badge = needPick ? { label: t("请选择账号"), variant: "info-light" as const } : STATUS_BADGE[status]

  return (
    <div className="bg-background flex h-svh flex-col">
      <header className="flex h-10 shrink-0 items-center gap-2 border-b px-3 text-sm">
        <span className="truncate font-medium">{name || t("数据库")}</span>
        <Badge variant={badge.variant} size="sm" role="status" data-testid="db-status">
          {badge.label}
        </Badge>
        {info && (
          <span className="text-muted-foreground truncate font-mono text-xs" title={info.version}>
            {[info.username, info.version].filter(Boolean).join(" · ")}
          </span>
        )}
        <Button size="xs" variant="ghost" className="ml-auto" onClick={() => setNativeOpen(true)} disabled={needPick}>
          <PlugIcon aria-hidden="true" />
          {t("客户端连接")}
        </Button>
      </header>
      {review && status === "connected" && <ReviewNotice review={review} onCancel={cancel} />}
      {needPick ? (
        <AccountPicker name={name} options={options} onChoose={choose} />
      ) : (
        <div className="relative flex min-h-0 flex-1">
          {info && status === "connected" ? (
            isRedis ? (
              <RedisConsole assetId={assetId} info={info} send={send} />
            ) : (
              <SqlConsole assetId={assetId} info={info} send={send} cancel={cancel} canExport={!!session?.export} />
            )
          ) : null}
          <SessionWatermark />
          {error && (
            <div className="absolute inset-0 flex items-center justify-center p-4">
              <Alert variant="destructive" className="max-w-md" role="alert">
                <AlertDescription>{error}</AlertDescription>
                <AlertAction>
                  <Button size="sm" variant="outline" onClick={() => setAttempt((n) => n + 1)}>
                    <RefreshCwIcon aria-hidden="true" />
                    {t("重新连接")}
                  </Button>
                </AlertAction>
              </Alert>
            </div>
          )}
        </div>
      )}
      {nativeOpen && <NativeAccessDialog asset={{ id: assetId, name, protocol }} accountId={accountId} onOpenChange={setNativeOpen} />}
    </div>
  )
}

function Limits({
  info,
  maxRows,
  setMaxRows,
  timeout,
  setTimeoutSec,
}: {
  info: ConnectedInfo
  maxRows: number
  setMaxRows: (n: number) => void
  timeout: number
  setTimeoutSec: (n: number) => void
}) {
  const num = (v: string, max: number) => Math.max(1, Math.min(max, Number(v.replace(/\D/g, "")) || 1))
  return (
    <>
      <InputGroup className="w-32">
        <InputGroupInput aria-label={t("最多返回行数")} inputMode="numeric" value={maxRows} onChange={(e) => setMaxRows(num(e.target.value, info.maxRowsMax))} />
        <InputGroupAddon align="inline-end">
          <InputGroupText>{t("行")}</InputGroupText>
        </InputGroupAddon>
      </InputGroup>
      <InputGroup className="w-24">
        <InputGroupInput aria-label={t("超时")} inputMode="numeric" value={timeout} onChange={(e) => setTimeoutSec(num(e.target.value, info.timeoutMax))} />
        <InputGroupAddon align="inline-end">
          <InputGroupText>s</InputGroupText>
        </InputGroupAddon>
      </InputGroup>
    </>
  )
}

function SqlConsole({
  assetId,
  info,
  send,
  cancel,
  canExport,
}: {
  assetId: string
  info: ConnectedInfo
  send: (r: Request) => Promise<Reply>
  cancel: () => void
  canExport: boolean
}) {
  const [sql, setSql] = useState("")
  const [running, setRunning] = useState(false)
  const [results, setResults] = useState<Result[] | null>(null)
  const [runError, setRunError] = useState("")
  const [runId, setRunId] = useState(0)
  const [maxRows, setMaxRows] = useState(info.maxRows)
  const [timeout, setTimeoutSec] = useState(info.timeout)
  const [database, setDatabase] = useState(info.database)
  const [databases, setDatabases] = useState<string[]>([])
  const [treeVersion, setTreeVersion] = useState(0)
  const history = useHistory(assetId)
  const editor = useRef<HTMLTextAreaElement>(null)
  const pg = info.protocol === "postgresql"

  useEffect(() => {
    if (!pg) return
    void send({ op: "browse", level: "databases" }).then((r) => setDatabases((r.entries ?? []).map((e) => e.name)))
  }, [pg, send])

  const run = async () => {
    const el = editor.current
    // 有选中文字时只执行选中部分
    const text = el && el.selectionStart !== el.selectionEnd ? sql.slice(el.selectionStart, el.selectionEnd) : sql
    if (!text.trim() || running) return
    setRunning(true)
    setRunError("")
    history.push(text.trim())
    const r = await send({ op: "exec", sql: text, maxRows, timeout })
    setRunning(false)
    if (r.error) setRunError(translateMessage(r.error))
    setResults(r.results ?? null)
    setRunId((n) => n + 1)
    if (r.database !== undefined && r.database !== database) setDatabase(r.database)
  }

  const exportCsv = async (index: number) => {
    const r = await send({ op: "export", index })
    if (r.error || !r.csv) {
      setRunError(translateMessage(r.error ?? t("没有可导出的结果")))
      return
    }
    const url = URL.createObjectURL(new Blob([r.csv], { type: "text/csv;charset=utf-8" }))
    const a = document.createElement("a")
    a.href = url
    a.download = `result-${new Date().toISOString().replace(/[:.]/g, "-")}.csv`
    a.click()
    URL.revokeObjectURL(url)
  }

  const switchDatabase = async (db: string) => {
    const r = await send({ op: "use", database: db })
    if (r.error) setRunError(translateMessage(r.error))
    else {
      setDatabase(r.database ?? db)
      setTreeVersion((n) => n + 1)
    }
  }

  return (
    <div className="flex min-h-0 flex-1">
      <aside className="flex w-64 shrink-0 flex-col gap-2 border-r py-2">
        {pg && databases.length > 0 && (
          <div className="px-2">
            <select
              aria-label={t("数据库")}
              className="border-input bg-background h-8 w-full rounded-md border px-2 text-xs"
              value={database}
              onChange={(e) => void switchDatabase(e.target.value)}
            >
              {databases.map((d) => (
                <option key={d} value={d}>
                  {d}
                </option>
              ))}
            </select>
          </div>
        )}
        <SqlSchemaTree
          protocol={info.protocol}
          version={treeVersion}
          browse={(req) => send({ op: "browse", ...req })}
          onPick={(s) => {
            setSql(s)
            editor.current?.focus()
          }}
        />
      </aside>
      <main className="flex min-w-0 flex-1 flex-col gap-2 p-2">
        <Textarea
          ref={editor}
          aria-label={t("SQL 语句")}
          spellCheck={false}
          className="h-40 shrink-0 resize-y font-mono text-sm"
          placeholder={t("输入 SQL，Ctrl+Enter 执行（有选中时只执行选中部分）")}
          value={sql}
          onChange={(e) => setSql(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) {
              e.preventDefault()
              void run()
            }
          }}
        />
        <div className="flex flex-wrap items-center gap-2">
          {running ? (
            <Button size="sm" variant="outline" onClick={cancel}>
              <SquareIcon aria-hidden="true" />
              {t("取消")}
            </Button>
          ) : (
            <Button size="sm" onClick={() => void run()} disabled={!sql.trim()}>
              <PlayIcon aria-hidden="true" />
              {t("执行")}
            </Button>
          )}
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button size="sm" variant="outline" disabled={history.items.length === 0}>
                <HistoryIcon aria-hidden="true" />
                {t("历史")}
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="start" className="max-h-80 max-w-xl overflow-auto">
              {history.items.map((h) => (
                <DropdownMenuItem key={h} onSelect={() => setSql(h)} className="font-mono text-xs">
                  <span className="truncate">{h}</span>
                </DropdownMenuItem>
              ))}
              <DropdownMenuSeparator />
              <DropdownMenuItem variant="destructive" onSelect={history.clear}>
                {t("清除历史")}
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
          <Limits info={info} maxRows={maxRows} setMaxRows={setMaxRows} timeout={timeout} setTimeoutSec={setTimeoutSec} />
          {database && <span className="text-muted-foreground ml-auto font-mono text-xs">{database}</span>}
        </div>
        {runError && (
          <Alert variant="destructive" role="alert">
            <AlertDescription>{runError}</AlertDescription>
          </Alert>
        )}
        <div className="flex min-h-0 flex-1 flex-col">{results && results.length > 0 && <ResultView key={runId} results={results} canExport={canExport} onExport={(i) => void exportCsv(i)} />}</div>
      </main>
    </div>
  )
}

type Line = { cmd: string; reply: string; error?: boolean }

/** Redis 命令行：逐条输入，回复按 redis-cli 的样式显示；↑↓ 翻历史 */
function RedisConsole({ assetId, info, send }: { assetId: string; info: ConnectedInfo; send: (r: Request) => Promise<Reply> }) {
  const [lines, setLines] = useState<Line[]>([])
  const [input, setInput] = useState("")
  const [running, setRunning] = useState(false)
  const [database, setDatabase] = useState(info.database || "0")
  const [cursor, setCursor] = useState(-1)
  const [treeVersion, setTreeVersion] = useState(0)
  const history = useHistory(assetId)
  const bottom = useRef<HTMLDivElement>(null)
  const inputRef = useRef<HTMLInputElement>(null)
  const browse = useCallback((req: Omit<Request, "op">) => send({ op: "browse", ...req }), [send])

  useEffect(() => {
    bottom.current?.scrollIntoView({ block: "end" })
  }, [lines])

  const run = async (cmd: string) => {
    if (!cmd.trim() || running) return
    setRunning(true)
    setInput("")
    setCursor(-1)
    history.push(cmd.trim())
    const r = await send({ op: "exec", sql: cmd, timeout: info.timeout })
    setRunning(false)
    const res = r.results?.[0]
    const reply = r.error ? translateMessage(r.error) : res?.kind === "error" || res?.kind === "blocked" ? `(error) ${translateMessage(res.error ?? "")}` : (res?.reply ?? "")
    setLines((prev) => [...prev.slice(-499), { cmd, reply, error: !!r.error || res?.kind === "error" || res?.kind === "blocked" }])
    if (r.database !== undefined && r.database !== database) {
      setDatabase(r.database)
      setTreeVersion((n) => n + 1)
    } else if (/^\s*(set|del|hset|lpush|rpush|sadd|zadd|expire|rename|flushdb|unlink)\b/i.test(cmd)) {
      setTreeVersion((n) => n + 1)
    }
    inputRef.current?.focus()
  }

  return (
    <div className="flex min-h-0 flex-1">
      <aside className="flex w-64 shrink-0 flex-col gap-2 border-r py-2">
        <RedisKeyBrowser
          version={treeVersion}
          browse={browse}
          onPick={(c) => {
            setInput(c)
            inputRef.current?.focus()
          }}
        />
      </aside>
      <main className="flex min-w-0 flex-1 flex-col bg-[#0b0b0c] font-mono text-sm text-white/90">
        <div className="min-h-0 flex-1 overflow-auto p-3" role="log" aria-label={t("命令输出")}>
          {lines.map((l, i) => (
            <div key={i} className="mb-2">
              <div className="text-white/60">
                {database}&gt; {l.cmd}
              </div>
              <pre className={`whitespace-pre-wrap break-all ${l.error ? "text-red-400" : ""}`}>{l.reply}</pre>
            </div>
          ))}
          <div ref={bottom} />
        </div>
        <form
          className="flex items-center gap-2 border-t border-white/10 px-3 py-2"
          onSubmit={(e) => {
            e.preventDefault()
            void run(input)
          }}
        >
          <span className="text-white/60">{database}&gt;</span>
          <Input
            ref={inputRef}
            aria-label={t("Redis 命令")}
            autoFocus
            spellCheck={false}
            autoComplete="off"
            disabled={running}
            className="h-8 flex-1 border-0 bg-transparent font-mono text-white shadow-none focus-visible:ring-0"
            value={input}
            onChange={(e) => setInput(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "ArrowUp" || e.key === "ArrowDown") {
                e.preventDefault()
                const next = Math.max(-1, Math.min(history.items.length - 1, cursor + (e.key === "ArrowUp" ? 1 : -1)))
                setCursor(next)
                setInput(next >= 0 ? history.items[next] : "")
              }
            }}
          />
          <Button
            type="button"
            size="icon-xs"
            variant="ghost"
            className="text-white/60 hover:bg-white/10 hover:text-white"
            aria-label={t("清除历史")}
            title={t("清除历史")}
            disabled={history.items.length === 0}
            onClick={() => {
              history.clear()
              setCursor(-1)
            }}
          >
            <EraserIcon aria-hidden="true" />
          </Button>
        </form>
      </main>
    </div>
  )
}

/** 语句命中复核规则：显示提交复核的文本（审批通过后执行的就是它），可以取消 */
function ReviewNotice({ review, onCancel }: { review: ReviewPending; onCancel: () => void }) {
  return (
    <Alert variant="info" className="rounded-none border-x-0 border-t-0" role="status" data-testid="db-review">
      <AlertDescription className="flex min-w-0 flex-col gap-1">
        <span>{t("语句需要复核，正在等待审批")}</span>
        <code className="truncate font-mono text-xs" title={review.statement}>
          {review.statement}
        </code>
      </AlertDescription>
      <AlertAction>
        <Button size="sm" variant="outline" onClick={onCancel}>
          <SquareIcon aria-hidden="true" />
          {t("取消")}
        </Button>
      </AlertAction>
    </Alert>
  )
}
