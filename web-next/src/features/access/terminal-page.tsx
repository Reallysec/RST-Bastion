// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { SessionWatermark } from "@/components/session-watermark"
import { useEffect, useRef, useState } from "react"
import { useSearchParams } from "react-router"
import { Terminal } from "@xterm/xterm"
import { FitAddon } from "@xterm/addon-fit"
import { WebLinksAddon } from "@xterm/addon-web-links"
import "@xterm/xterm/css/xterm.css"

import { FolderIcon, RefreshCwIcon } from "lucide-react"

import { Alert, AlertAction, AlertDescription } from "@/components/reui/alert"
import { Badge } from "@/components/reui/badge"
import { Button } from "@/components/ui/button"
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet"
import { ee } from "@/ee-registry"
import { FileBrowser } from "@/features/files/file-browser"
import { wsUrl } from "@/lib/ws"
import { AccountPicker, useAccountChoice } from "./account-picker"
import { cancelUnusedSession, createSession, markConnected, sessionFilePerms, type AccessSession } from "./session-api"
import { t, translateMessage } from "@/lib/i18n"

// 与后端 server/api/term.go 中的消息类型一致：首字符为类型，其余为内容
const MSG = { Closed: 0, Connected: 1, Data: 2, Resize: 3, Ping: 4 } as const
type Status = "connecting" | "connected" | "closed"

const STATUS_BADGE: Record<Status, { label: string; variant: "info-light" | "success-light" | "destructive-light" }> = {
  connecting: { label: t("连接中"), variant: "info-light" },
  connected: { label: t("已连接"), variant: "success-light" },
  closed: { label: t("已断开"), variant: "destructive-light" },
}

function encode(type: number, content: string) {
  return `${type}${content}`
}

export function TerminalPage() {
  const [params] = useSearchParams()
  const assetId = params.get("assetId") ?? ""
  const name = params.get("name") ?? ""
  const containerRef = useRef<HTMLDivElement>(null)
  const [status, setStatus] = useState<Status>("connecting")
  const [session, setSession] = useState<AccessSession | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [attempt, setAttempt] = useState(0)
  const [filesOpen, setFilesOpen] = useState(false)
  const { accountId, needPick, options, choose } = useAccountChoice(assetId)

  useEffect(() => {
    document.title = name ? t("{name} - 终端", { name }) : t("终端")
  }, [name])

  useEffect(() => {
    // 有多个账号时等用户选定再连接
    if (!containerRef.current || accountId === undefined) return

    const term = new Terminal({
      fontFamily: 'Menlo, Monaco, Consolas, "Courier New", monospace',
      fontSize: 14,
      cursorBlink: true,
      theme: { background: "#0b0b0c" },
    })
    const fit = new FitAddon()
    term.loadAddon(fit)
    term.loadAddon(new WebLinksAddon())
    term.open(containerRef.current)
    fit.fit()
    term.focus()

    const red = (msg: string) => term.writeln(`\x1b[1;31m${msg}\x1b[0m`)
    let ws: WebSocket | undefined
    let ping: number | undefined
    let disposed = false
    let connected = false
    let announced = false
    let sessionId = ""
    const fail = (msg: string) => {
      if (disposed || announced) return
      announced = true
      red(msg)
      setError(msg)
      setStatus("closed")
    }

    const sendResize = () => {
      fit.fit()
      if (ws?.readyState === WebSocket.OPEN) {
        ws.send(encode(MSG.Resize, btoa(JSON.stringify({ cols: term.cols, rows: term.rows }))))
      }
    }
    const observer = new ResizeObserver(() => sendResize())
    observer.observe(containerRef.current)

    const start = assetId
      ? createSession(assetId, "native", accountId)
      : Promise.reject(new Error(t("缺少资产参数，请从资产列表重新打开")))

    term.writeln(t("正在创建会话…"))
    start
      .then((session) => {
        sessionId = session.id
        if (disposed) {
          cancelUnusedSession(session.id)
          return
        }
        setSession(session)
        setError(null)
        ws = new WebSocket(wsUrl(`/sessions/${session.id}/ssh`, { cols: term.cols, rows: term.rows }))
        ws.onopen = () => {
          ping = window.setInterval(() => ws?.send(encode(MSG.Ping, "")), 10_000)
        }
        ws.onmessage = (e: MessageEvent<string>) => {
          const type = Number(e.data.charAt(0))
          const content = e.data.slice(1)
          switch (type) {
            case MSG.Connected:
              term.clear()
              connected = true
              setStatus("connected")
              setError(null)
              void markConnected(session.id).catch(() => {})
              sendResize()
              break
            case MSG.Data:
              term.write(content)
              break
            case MSG.Closed:
              fail(translateMessage(content) || t("连接已关闭。"))
              ws?.close()
              break
          }
        }
        ws.onclose = () => {
          window.clearInterval(ping)
          if (!announced) fail(t("连接已关闭。"))
        }
        term.onData((data) => {
          if (ws?.readyState === WebSocket.OPEN) ws.send(encode(MSG.Data, data))
        })
      })
      .catch((e: unknown) => {
        fail(t("创建会话失败：{message}", { message: e instanceof Error ? e.message : String(e) }))
      })

    const onBeforeUnload = (e: BeforeUnloadEvent) => {
      if (sessionId && !connected) cancelUnusedSession(sessionId)
      if (ws?.readyState === WebSocket.OPEN) e.preventDefault()
    }
    window.addEventListener("beforeunload", onBeforeUnload)

    return () => {
      disposed = true
      if (sessionId && !connected) cancelUnusedSession(sessionId)
      window.removeEventListener("beforeunload", onBeforeUnload)
      observer.disconnect()
      window.clearInterval(ping)
      if (ws) {
        // 先解除回调再关闭，避免向已销毁的终端写入
        ws.onmessage = null
        ws.onclose = null
        ws.close()
      }
      term.dispose()
    }
  }, [assetId, accountId, attempt])

  const badge = needPick
    ? { label: t("请选择账号"), variant: "info-light" as const }
    : STATUS_BADGE[status]

  return (
    <div className="flex h-svh flex-col bg-[#0b0b0c]">
      <header className="flex h-9 shrink-0 items-center gap-2 border-b border-white/10 px-3 text-xs text-white/80">
        <span className="truncate font-medium">{name || t("终端")}</span>
        <Badge variant={badge.variant} size="sm" role="status">
          {badge.label}
        </Badge>
        <div className="ml-auto flex items-center gap-1">
          {session && status === "connected" && ee.sessionSharing && <ee.sessionSharing.ShareButton sessionId={session.id} />}
          {session?.fileSystem === "1" && status === "connected" && (
            <Button
              size="xs"
              variant="ghost"
              className="text-white/80 hover:bg-white/10 hover:text-white"
              onClick={() => setFilesOpen(true)}
            >
              <FolderIcon aria-hidden="true" />
              {t("文件")}
            </Button>
          )}
        </div>
      </header>
      {needPick ? (
        <AccountPicker name={name} options={options} onChoose={choose} />
      ) : (
        <div className="relative min-h-0 flex-1">
          <div ref={containerRef} className="absolute inset-0 p-1" />
          <SessionWatermark />
          {error && (
            <div className="absolute inset-0 flex items-center justify-center p-4">
              <Alert variant="destructive" className="max-w-md">
                <AlertDescription>{error}</AlertDescription>
                <AlertAction>
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={() => {
                      setError(null)
                      setStatus("connecting")
                      setSession(null)
                      setAttempt((n) => n + 1)
                    }}
                  >
                    <RefreshCwIcon aria-hidden="true" />
                    {t("重新连接")}
                  </Button>
                </AlertAction>
              </Alert>
            </div>
          )}
        </div>
      )}
      {session && (
        <Sheet open={filesOpen} onOpenChange={setFilesOpen}>
          <SheetContent className="w-full gap-0 sm:max-w-3xl">
            <SheetHeader>
              <SheetTitle>{t("文件管理")}</SheetTitle>
              <SheetDescription>{t("通过 SFTP 访问 {name}，操作会记录到文件日志。", { name: name || t("当前主机") })}</SheetDescription>
            </SheetHeader>
            <div className="flex min-h-0 flex-1 flex-col px-4 pb-4">
              <FileBrowser base={`/sessions/${session.id}`} permissions={sessionFilePerms(session)} />
            </div>
          </SheetContent>
        </Sheet>
      )}
    </div>
  )
}
