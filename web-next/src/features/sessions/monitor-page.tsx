// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { useCallback, useEffect, useRef, useState } from "react"
import { useSearchParams } from "react-router"
import Guacamole from "guacamole-common-js"
import { Terminal } from "@xterm/xterm"
import { FitAddon } from "@xterm/addon-fit"
import "@xterm/xterm/css/xterm.css"

import { Badge } from "@/components/reui/badge"
import { wsBase, wsQuery, wsUrl } from "@/lib/ws"
import { isDbMode, isTerminalMode } from "./session-api"
import { t, translateMessage } from "@/lib/i18n"

/** 字符终端只读监控：订阅 ssh-monitor，只显示不输入 */
function TerminalMonitor({ sessionId, onClosed }: { sessionId: string; onClosed: () => void }) {
  const ref = useRef<HTMLDivElement>(null)
  useEffect(() => {
    if (!ref.current) return
    const term = new Terminal({ fontSize: 14, disableStdin: true, theme: { background: "#0b0b0c" } })
    const fit = new FitAddon()
    term.loadAddon(fit)
    term.open(ref.current)
    fit.fit()
    term.writeln(t("等待用户输入…"))
    const observer = new ResizeObserver(() => fit.fit())
    observer.observe(ref.current)

    let waiting = true
    const ws = new WebSocket(wsUrl(`/sessions/${sessionId}/ssh-monitor`))
    ws.onmessage = (e: MessageEvent<string>) => {
      const type = Number(e.data.charAt(0))
      const content = e.data.slice(1)
      if (type === 2) {
        if (waiting) {
          waiting = false
          term.clear()
        }
        term.write(content)
      } else if (type === 0) {
        term.writeln(`\r\n\x1b[1;31m${translateMessage(content)}\x1b[0m`)
        ws.close()
      }
    }
    ws.onclose = onClosed
    return () => {
      observer.disconnect()
      // 先解除回调再关闭，避免卸载时误报“会话已结束”
      ws.onmessage = null
      ws.onclose = null
      ws.close()
      term.dispose()
    }
  }, [sessionId, onClosed])
  return <div ref={ref} className="min-h-0 flex-1 p-1" />
}

/** 图形会话只读监控：tunnel-monitor 以只读模式加入原会话 */
function GuacMonitor({ sessionId, onClosed }: { sessionId: string; onClosed: () => void }) {
  const ref = useRef<HTMLDivElement>(null)
  useEffect(() => {
    const host = ref.current
    if (!host) return
    const tunnel = new Guacamole.WebSocketTunnel(wsBase(`/sessions/${sessionId}/tunnel-monitor`))
    const client = new Guacamole.Client(tunnel)
    const display = client.getDisplay()
    host.appendChild(display.getElement())
    const fit = () => {
      if (display.getWidth() && display.getHeight()) {
        display.scale(Math.min(host.clientWidth / display.getWidth(), host.clientHeight / display.getHeight()))
      }
    }
    display.onresize = fit
    const observer = new ResizeObserver(fit)
    observer.observe(host)
    client.onstatechange = (s) => {
      if (s === Guacamole.Client.State.DISCONNECTED) onClosed()
    }
    client.connect(wsQuery())
    return () => {
      observer.disconnect()
      client.onstatechange = null
      client.disconnect()
      host.innerHTML = ""
    }
  }, [sessionId, onClosed])
  return <div ref={ref} className="relative min-h-0 flex-1 overflow-hidden" />
}

export function MonitorPage() {
  const [params] = useSearchParams()
  const sessionId = params.get("sessionId") ?? ""
  const mode = params.get("mode") ?? ""
  const name = params.get("name") ?? ""
  const [closed, setClosed] = useState(false)
  const onClosed = useCallback(() => setClosed(true), [])

  useEffect(() => {
    document.title = t("{name} - 实时监控", { name: name || t("会话") })
  }, [name])

  return (
    <div className="flex h-svh flex-col bg-[#0b0b0c]">
      <header className="flex h-9 shrink-0 items-center gap-2 border-b border-white/10 px-3 text-xs text-white/80">
        <span className="truncate font-medium">{name || t("会话")}</span>
        <Badge variant={closed ? "destructive-light" : "success-light"} size="sm">
          {closed ? t("会话已结束") : t("实时监控（只读）")}
        </Badge>
      </header>
      {isTerminalMode(mode) || isDbMode(mode) ? (
        <TerminalMonitor sessionId={sessionId} onClosed={onClosed} />
      ) : (
        <GuacMonitor sessionId={sessionId} onClosed={onClosed} />
      )}
    </div>
  )
}
