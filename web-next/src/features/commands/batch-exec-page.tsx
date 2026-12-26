// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { useEffect, useMemo, useRef, useState } from "react"
import { useSearchParams } from "react-router"
import { useQuery } from "@tanstack/react-query"
import { Terminal } from "@xterm/xterm"
import { FitAddon } from "@xterm/addon-fit"
import "@xterm/xterm/css/xterm.css"
import { SendIcon, XIcon } from "lucide-react"

import { Badge } from "@/components/reui/badge"
import { Button } from "@/components/ui/button"
import { InputGroup, InputGroupAddon, InputGroupButton, InputGroupInput } from "@/components/ui/input-group"
import { createSession, markConnected } from "@/features/access/session-api"
import { api } from "@/lib/api"
import { t } from "@/lib/i18n"
import { wsUrl } from "@/lib/ws"

// 与 server/api/term.go 的消息类型一致
const MSG = { Closed: 0, Connected: 1, Data: 2, Resize: 3, Ping: 4 } as const
type Status = "connecting" | "connected" | "closed"
type Target = { id: string; name: string }

/** 单台主机的终端：连上后依次发送指令；send 由父组件用于广播输入 */
function Pane({
  target,
  commands,
  register,
  onRemove,
}: {
  target: Target
  commands: string[]
  register: (id: string, send: ((data: string) => void) | null) => void
  onRemove: () => void
}) {
  const ref = useRef<HTMLDivElement>(null)
  const [status, setStatus] = useState<Status>("connecting")

  useEffect(() => {
    const host = ref.current
    if (!host) return
    const term = new Terminal({ fontSize: 13, theme: { background: "#0b0b0c" }, fontFamily: 'Menlo, Monaco, Consolas, "Courier New", monospace' })
    const fit = new FitAddon()
    term.loadAddon(fit)
    term.open(host)
    fit.fit()
    term.writeln(t("正在创建会话…"))

    let ws: WebSocket | undefined
    let ping: number | undefined
    let disposed = false
    const send = (type: number, content: string) => ws?.readyState === WebSocket.OPEN && ws.send(`${type}${content}`)
    const resize = () => {
      fit.fit()
      send(MSG.Resize, btoa(JSON.stringify({ cols: term.cols, rows: term.rows })))
    }
    const observer = new ResizeObserver(resize)
    observer.observe(host)
    term.onData((d) => send(MSG.Data, d))

    createSession(target.id, "native")
      .then((session) => {
        if (disposed) return
        ws = new WebSocket(wsUrl(`/sessions/${session.id}/ssh`, { cols: term.cols, rows: term.rows }))
        ws.onopen = () => {
          ping = window.setInterval(() => send(MSG.Ping, ""), 10_000)
        }
        ws.onmessage = (e: MessageEvent<string>) => {
          const type = Number(e.data.charAt(0))
          const content = e.data.slice(1)
          if (type === MSG.Connected) {
            term.clear()
            setStatus("connected")
            void markConnected(session.id).catch(() => {})
            resize()
            for (const line of commands) send(MSG.Data, `${line}\r`)
          } else if (type === MSG.Data) {
            term.write(content)
          } else if (type === MSG.Closed) {
            term.writeln(`\r\n\x1b[1;31m${content}\x1b[0m`)
            ws?.close()
          }
        }
        ws.onclose = () => {
          window.clearInterval(ping)
          setStatus("closed")
          register(target.id, null)
        }
        register(target.id, (data) => send(MSG.Data, data))
      })
      .catch((e: unknown) => {
        term.writeln(`\x1b[1;31m${t("创建会话失败：{error}", { error: e instanceof Error ? e.message : String(e) })}\x1b[0m`)
        setStatus("closed")
      })

    return () => {
      disposed = true
      register(target.id, null)
      observer.disconnect()
      window.clearInterval(ping)
      if (ws) {
        ws.onmessage = null
        ws.onclose = null
        ws.close()
      }
      term.dispose()
    }
    // commands 只在首次连接时使用
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [target.id])

  const badge =
    status === "connected"
      ? { label: t("已连接"), variant: "success-light" as const }
      : status === "connecting"
        ? { label: t("连接中"), variant: "info-light" as const }
        : { label: t("已断开"), variant: "destructive-light" as const }

  return (
    <div className="flex min-h-0 flex-col overflow-hidden rounded-lg border border-white/10 bg-[#0b0b0c]">
      <div className="flex h-8 shrink-0 items-center gap-2 border-b border-white/10 px-2 text-xs text-white/80">
        <span className="truncate font-medium">{target.name}</span>
        <Badge variant={badge.variant} size="sm">
          {badge.label}
        </Badge>
        <Button
          size="icon-xs"
          variant="ghost"
          className="ml-auto text-white/60 hover:bg-white/10 hover:text-white"
          aria-label={t("关闭 {name}", { name: target.name })}
          onClick={onRemove}
        >
          <XIcon aria-hidden="true" />
        </Button>
      </div>
      <div ref={ref} className="min-h-0 flex-1 p-1" />
    </div>
  )
}

export function BatchExecPage() {
  const [params] = useSearchParams()
  const commandId = params.get("commandId") ?? ""
  // 普通用户从“我的指令”发起时读自己的指令接口
  const commandBase = params.get("source") === "worker" ? "/worker/commands" : "/commands"
  const initialTargets = useMemo<Target[]>(() => {
    try {
      const v = JSON.parse(params.get("assets") ?? "[]") as Target[]
      return Array.isArray(v) ? v.filter((t) => typeof t?.id === "string") : []
    } catch {
      return []
    }
  }, [params])
  const [targets, setTargets] = useState(initialTargets)
  const [input, setInput] = useState("")
  const senders = useRef(new Map<string, (data: string) => void>())

  const command = useQuery({
    queryKey: ["command", commandBase, commandId],
    queryFn: () => api.get<{ name: string; content: string }>(`${commandBase}/${commandId}`),
    enabled: Boolean(commandId),
  })
  const lines = useMemo(
    () => (command.data?.content ?? "").split("\n").map((l) => l.trimEnd()).filter((l) => l.trim() !== ""),
    [command.data]
  )

  useEffect(() => {
    document.title = command.data ? t("{name} - 批量执行", { name: command.data.name }) : t("批量执行")
  }, [command.data])

  const register = (id: string, send: ((data: string) => void) | null) => {
    if (send) senders.current.set(id, send)
    else senders.current.delete(id)
  }
  const broadcast = () => {
    if (!input) return
    senders.current.forEach((send) => send(`${input}\r`))
    setInput("")
  }

  const cols = targets.length <= 1 ? "grid-cols-1" : targets.length <= 4 ? "md:grid-cols-2" : "md:grid-cols-2 xl:grid-cols-3"

  return (
    <div className="flex h-svh flex-col gap-2 bg-[#141416] p-2">
      <header className="flex shrink-0 flex-col gap-2 sm:flex-row sm:items-center">
        <div className="min-w-0 text-sm text-white/80">
          <span className="font-medium">{command.data?.name ?? t("批量执行")}</span>
          <span className="ml-2 text-xs text-white/50">{t("{count} 台主机", { count: targets.length })}</span>
        </div>
        <form
          className="sm:ml-auto sm:w-[28rem]"
          onSubmit={(e) => {
            e.preventDefault()
            broadcast()
          }}
        >
          <InputGroup className="border-white/15 bg-white/5 text-white">
            <InputGroupInput
              aria-label={t("向所有主机发送命令")}
              placeholder={t("输入命令，回车发送到所有已连接的主机")}
              className="font-mono"
              value={input}
              onChange={(e) => setInput(e.target.value)}
            />
            <InputGroupAddon align="inline-end">
              <InputGroupButton type="submit" size="xs" disabled={!input}>
                <SendIcon aria-hidden="true" />
                {t("发送")}
              </InputGroupButton>
            </InputGroupAddon>
          </InputGroup>
        </form>
      </header>
      {command.isLoading ? (
        <div className="flex flex-1 items-center justify-center text-sm text-white/60">{t("正在加载指令…")}</div>
      ) : command.error || targets.length === 0 ? (
        <div className="flex flex-1 items-center justify-center text-sm text-white/60">
          {command.error ? t("指令不存在或无权访问") : t("没有选择主机，请从动态指令页面重新发起")}
        </div>
      ) : (
        <div className={`grid min-h-0 flex-1 auto-rows-fr gap-2 ${cols}`}>
          {targets.map((t) => (
            <Pane
              key={t.id}
              target={t}
              commands={lines}
              register={register}
              onRemove={() => setTargets((list) => list.filter((x) => x.id !== t.id))}
            />
          ))}
        </div>
      )}
    </div>
  )
}
