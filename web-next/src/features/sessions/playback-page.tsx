// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { useEffect, useRef, useState } from "react"
import { useSearchParams } from "react-router"
import Guacamole from "guacamole-common-js"
import * as AsciinemaPlayer from "asciinema-player"
import "asciinema-player/dist/bundle/asciinema-player.css"
import { AlertCircleIcon, PauseIcon, PlayIcon } from "lucide-react"

import { Alert, AlertDescription } from "@/components/reui/alert"
import { Button } from "@/components/ui/button"
import { Slider } from "@/components/ui/slider"
import { orgHeader, tokenStore } from "@/lib/api"
import { isTerminalMode } from "./session-api"
import { t, translateMessage } from "@/lib/i18n"

function recordingUrl(sessionId: string) {
  return `/api/sessions/${encodeURIComponent(sessionId)}/recording`
}

function authHeaders(): Record<string, string> {
  const token = tokenStore.get()
  return token ? { "X-Auth-Token": token, ...orgHeader() } : orgHeader()
}

function formatMs(ms: number) {
  const s = Math.floor(ms / 1000)
  return `${String(Math.floor(s / 60)).padStart(2, "0")}:${String(s % 60).padStart(2, "0")}`
}

/** 字符终端录像（asciicast），令牌放在请求头中，不出现在地址里 */
function TerminalPlayback({ sessionId }: { sessionId: string }) {
  const ref = useRef<HTMLDivElement>(null)
  useEffect(() => {
    if (!ref.current) return
    const player = AsciinemaPlayer.create(
      { url: recordingUrl(sessionId), fetchOpts: { headers: authHeaders() } },
      ref.current,
      { fit: "both", autoPlay: true, terminalFontFamily: 'Menlo, Monaco, Consolas, "Courier New", monospace' }
    )
    return () => player.dispose()
  }, [sessionId])
  return <div ref={ref} className="min-h-0 flex-1" />
}

/** Guacamole 录像（RDP/VNC/Telnet 等） */
function GuacPlayback({ sessionId }: { sessionId: string }) {
  const hostRef = useRef<HTMLDivElement>(null)
  const recordingRef = useRef<Guacamole.SessionRecording | null>(null)
  const [playing, setPlaying] = useState(false)
  const [position, setPosition] = useState(0)
  const [duration, setDuration] = useState(0)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    const host = hostRef.current
    if (!host) return
    const tunnel = new Guacamole.StaticHTTPTunnel(recordingUrl(sessionId), false, authHeaders())
    const recording = new Guacamole.SessionRecording(tunnel)
    recordingRef.current = recording
    const display = recording.getDisplay()
    host.appendChild(display.getElement())

    const fit = () => {
      if (display.getWidth() && display.getHeight()) {
        display.scale(Math.min(host.clientWidth / display.getWidth(), host.clientHeight / display.getHeight()))
      }
    }
    display.onresize = fit
    const observer = new ResizeObserver(fit)
    observer.observe(host)

    recording.onplay = () => setPlaying(true)
    recording.onpause = () => setPlaying(false)
    recording.onprogress = (d) => setDuration(d)
    recording.onseek = (p) => setPosition(p)
    tunnel.onerror = (s) => setError((s.message && translateMessage(s.message)) || t("录像加载失败"))
    // connect() 之后录像还没有任何帧，这时调用 play() 什么也不做；等加载完再自动播放
    recording.onload = () => recording.play()
    recording.connect()

    return () => {
      observer.disconnect()
      recording.disconnect()
      host.innerHTML = ""
    }
  }, [sessionId])

  const toggle = () => {
    const r = recordingRef.current
    if (!r) return
    if (r.isPlaying()) r.pause()
    else r.play()
  }

  return (
    <>
      <div className="relative min-h-0 flex-1">
        <div ref={hostRef} className="absolute inset-0 flex items-center justify-center overflow-hidden" />
        {error && (
          <div className="absolute inset-0 flex items-center justify-center p-4">
            <Alert variant="destructive" className="max-w-md">
              <AlertCircleIcon aria-hidden="true" />
              <AlertDescription>{error}</AlertDescription>
            </Alert>
          </div>
        )}
      </div>
      <div className="flex h-11 shrink-0 items-center gap-3 border-t border-white/10 px-3 text-xs text-white/80">
        <Button
          size="icon-sm"
          variant="ghost"
          className="text-white hover:bg-white/10"
          aria-label={playing ? t("暂停") : t("播放")}
          onClick={toggle}
        >
          {playing ? <PauseIcon aria-hidden="true" /> : <PlayIcon aria-hidden="true" />}
        </Button>
        <Slider
          min={0}
          max={Math.max(duration, 1)}
          value={[position]}
          aria-label={t("播放进度")}
          className="flex-1"
          onValueChange={([v]) => setPosition(v)}
          onValueCommit={([v]) => recordingRef.current?.seek(v)}
        />
        <span className="tabular-nums">
          {formatMs(position)} / {formatMs(duration)}
        </span>
      </div>
    </>
  )
}

export function PlaybackPage() {
  const [params] = useSearchParams()
  const sessionId = params.get("sessionId") ?? ""
  const mode = params.get("mode") ?? ""
  const name = params.get("name") ?? ""

  useEffect(() => {
    document.title = t("{name} - 录像回放", { name: name || t("会话") })
  }, [name])

  return (
    <div className="flex h-svh flex-col bg-[#0b0b0c]">
      <header className="flex h-9 shrink-0 items-center gap-2 border-b border-white/10 px-3 text-xs text-white/80">
        <span className="truncate font-medium">{name || t("会话")}</span>
        <span className="text-white/50">{t("录像回放")}</span>
      </header>
      {sessionId ? (
        isTerminalMode(mode) ? <TerminalPlayback sessionId={sessionId} /> : <GuacPlayback sessionId={sessionId} />
      ) : (
        <p className="p-4 text-sm text-white/70">{t("缺少会话参数")}</p>
      )}
    </div>
  )
}
