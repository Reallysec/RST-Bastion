// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { SessionWatermark } from "@/components/session-watermark"
import { useEffect, useRef, useState } from "react"
import { useSearchParams } from "react-router"
import Guacamole from "guacamole-common-js"
import { AlertCircleIcon, ClipboardIcon, FolderIcon, KeyboardIcon, RefreshCwIcon, SendIcon } from "lucide-react"
import { toast } from "sonner"

import { Alert, AlertAction, AlertDescription } from "@/components/reui/alert"
import { Badge } from "@/components/reui/badge"
import { Button } from "@/components/ui/button"
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog"
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from "@/components/ui/dropdown-menu"
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet"
import { Textarea } from "@/components/ui/textarea"
import { ee } from "@/ee-registry"
import { FileBrowser } from "@/features/files/file-browser"
import { wsBase, wsQuery } from "@/lib/ws"
import { AccountPicker, useAccountChoice } from "./account-picker"
import { cancelUnusedSession, createSession, markConnected, sessionFilePerms, type AccessSession } from "./session-api"
import { t, translateMessage } from "@/lib/i18n"

type Status = "connecting" | "connected" | "closed"

// Guacamole 状态码 → 中文提示（参考 guacamole-protocol 状态码）
const ERRORS: Record<number, string> = {
  256: t("不支持的访问请求"),
  512: t("远程服务异常，请检查目标设备能否正常访问"),
  513: t("服务器忙碌"),
  514: t("连接远程服务器超时"),
  515: t("远程服务异常"),
  516: t("资源不存在"),
  517: t("资源冲突"),
  518: t("资源已关闭"),
  519: t("远程服务器无法访问"),
  520: t("远程服务器无响应"),
  521: t("会话已被其他连接占用"),
  768: t("请求参数错误"),
  769: t("身份认证失败，请检查账号密码"),
  771: t("目标服务器拒绝登录，请检查账号密码（经 RD 网关时也包括网关账号），或账号是否被锁定、有无远程登录权限"),
  776: t("客户端超时"),
  781: t("客户端数据过多"),
  783: t("客户端数据类型错误"),
  797: t("客户端连接过多"),
  800: t("会话不存在或已结束"),
  801: t("无法连接远程桌面服务（guacd），请联系管理员"),
  802: t("管理员已断开此会话"),
  803: t("接入网关不可用"),
  804: t("接入网关创建隧道失败"),
  805: t("资产离线"),
  806: t("建立 SSH 连接失败"),
}

// 常用组合键（X11 keysym）
const COMBOS: { label: string; keys: number[] }[] = [
  { label: "Ctrl + Alt + Delete", keys: [0xffe3, 0xffe9, 0xffff] },
  { label: t("Windows 键"), keys: [0xffeb] },
  { label: "Alt + Tab", keys: [0xffe9, 0xff09] },
  { label: "Ctrl + Alt + Backspace", keys: [0xffe3, 0xffe9, 0xff08] },
]

const STATUS_BADGE: Record<
  Status,
  {
    label: string
    variant: "info-light" | "success-light" | "destructive-light"
  }
> = {
  connecting: { label: t("连接中"), variant: "info-light" },
  connected: { label: t("已连接"), variant: "success-light" },
  closed: { label: t("已断开"), variant: "destructive-light" },
}

export function DesktopPage() {
  const [params] = useSearchParams()
  const assetId = params.get("assetId") ?? ""
  const name = params.get("name") ?? ""
  const protocol = params.get("protocol") ?? ""

  const displayRef = useRef<HTMLDivElement>(null)
  const clientRef = useRef<Guacamole.Client | null>(null)
  const sinkRef = useRef<Guacamole.InputSink | null>(null)
  const [session, setSession] = useState<AccessSession | null>(null)
  const [filesOpen, setFilesOpen] = useState(false)
  const [remoteClip, setRemoteClip] = useState("")
  const [clipOpen, setClipOpen] = useState(false)
  const [clipDraft, setClipDraft] = useState("")
  const [status, setStatus] = useState<Status>("connecting")
  const [error, setError] = useState<string | null>(null)
  const { accountId, needPick, options, choose } = useAccountChoice(assetId)

  useEffect(() => {
    document.title = name ? t("{name} - 远程桌面", { name }) : t("远程桌面")
  }, [name])

  useEffect(() => {
    // 有多个账号时等用户选定再连接
    if (!displayRef.current || accountId === undefined) return
    const host = displayRef.current
    let disposed = false
    let connected = false
    let sessionId = ""
    let cleanupInput: (() => void) | undefined

    const fail = (msg: string) => {
      setError(msg)
      setStatus("closed")
    }

    const start = assetId ? createSession(assetId, "guacd", accountId) : Promise.reject(new Error(t("缺少资产参数，请从资产列表重新打开")))

    start
      .then((session) => {
        sessionId = session.id
        if (disposed) {
          cancelUnusedSession(session.id)
          return
        }
        setSession(session)
        const tunnel = new Guacamole.WebSocketTunnel(wsBase(`/sessions/${session.id}/tunnel`))
        const client = new Guacamole.Client(tunnel)
        clientRef.current = client

        const display = client.getDisplay()
        const element = display.getElement()
        host.appendChild(element)

        const rescale = () => {
          if (!display.getWidth() || !display.getHeight()) return
          display.scale(Math.min(host.clientWidth / display.getWidth(), host.clientHeight / display.getHeight()))
        }
        display.onresize = rescale

        client.onstatechange = (state) => {
          if (state === Guacamole.Client.State.CONNECTED) {
            connected = true
            setStatus("connected")
            void markConnected(session.id).catch(() => {})
          } else if (state === Guacamole.Client.State.DISCONNECTED) {
            setStatus("closed")
          }
        }
        const onError = (s: Guacamole.Status) => fail(ERRORS[s.code] ?? (s.message ? translateMessage(s.message) : undefined) ?? t("连接异常（{code}）", { code: s.code }))
        client.onerror = onError
        tunnel.onerror = onError

        // 远端剪贴板 → 本地（策略禁止复制时后端不会下发）
        client.onclipboard = (stream, mimetype) => {
          if (!/^text\//.test(mimetype)) return
          const reader = new Guacamole.StringReader(stream)
          let data = ""
          reader.ontext = (text) => (data += text)
          reader.onend = () => {
            setRemoteClip(data)
            // 只有 HTTPS 或 localhost 下浏览器才提供剪贴板接口；其他情况在“剪贴板”对话框里复制
            void navigator.clipboard?.writeText(data).catch(() => {})
          }
        }

        // 键盘：InputSink 保证焦点，Keyboard 负责 keysym 转换
        const sink = new Guacamole.InputSink()
        sinkRef.current = sink
        host.appendChild(sink.getElement())
        sink.focus()
        const keyboard = new Guacamole.Keyboard(sink.getElement())
        keyboard.onkeydown = (keysym) => {
          client.sendKeyEvent(1, keysym)
        }
        keyboard.onkeyup = (keysym) => client.sendKeyEvent(0, keysym)
        // 焦点离开（切换窗口、打开对话框）时收不到按键抬起，不重置的话 Ctrl/Alt 等会一直处于按下状态
        const releaseKeys = () => keyboard.reset()
        sink.getElement().addEventListener("blur", releaseKeys)
        window.addEventListener("blur", releaseKeys)

        const mouse = new Guacamole.Mouse(element)
        mouse.onEach(["mousedown", "mousemove", "mouseup"], (e) => {
          sink.focus()
          client.sendMouseState((e as Guacamole.Mouse.Event).state, true)
        })
        const touch = new Guacamole.Mouse.Touchpad(element)
        touch.onEach(["mousedown", "mousemove", "mouseup"], (e) => {
          client.sendMouseState((e as Guacamole.Mouse.Event).state, true)
        })

        const observer = new ResizeObserver(() => {
          client.sendSize(host.clientWidth, host.clientHeight)
          rescale()
        })
        observer.observe(host)

        cleanupInput = () => {
          observer.disconnect()
          sink.getElement().removeEventListener("blur", releaseKeys)
          window.removeEventListener("blur", releaseKeys)
          keyboard.onkeydown = null
          keyboard.onkeyup = null
        }

        const dpi = protocol === "telnet" ? 192 : 96
        client.connect(wsQuery({ width: host.clientWidth, height: host.clientHeight, dpi }))
      })
      .catch((e: unknown) => fail(t("创建会话失败：{message}", { message: e instanceof Error ? e.message : String(e) })))

    const onBeforeUnload = () => {
      if (sessionId && !connected) cancelUnusedSession(sessionId)
    }
    window.addEventListener("beforeunload", onBeforeUnload)

    return () => {
      disposed = true
      if (sessionId && !connected) cancelUnusedSession(sessionId)
      window.removeEventListener("beforeunload", onBeforeUnload)
      cleanupInput?.()
      if (clientRef.current) {
        clientRef.current.onstatechange = null
        clientRef.current.onerror = null
      }
      clientRef.current?.disconnect()
      host.innerHTML = ""
    }
  }, [assetId, protocol, accountId])

  function sendCombo(keys: number[]) {
    const client = clientRef.current
    if (!client) return
    keys.forEach((k) => client.sendKeyEvent(1, k))
    keys
      .slice()
      .reverse()
      .forEach((k) => client.sendKeyEvent(0, k))
  }

  function openClipboard() {
    setClipDraft(remoteClip)
    setClipOpen(true)
  }

  function closeClipboard() {
    setClipOpen(false)
    window.setTimeout(() => sinkRef.current?.focus(), 0)
  }

  /** 不依赖 navigator.clipboard：用户在对话框里 Ctrl+V 粘贴，HTTP 内网地址下也能用 */
  function sendClipboard() {
    const client = clientRef.current
    if (!client) return
    const writer = new Guacamole.StringWriter(client.createClipboardStream("text/plain"))
    writer.sendText(clipDraft)
    writer.sendEnd()
    setRemoteClip(clipDraft)
    toast.success(t("已发送到远程剪贴板，在远程桌面中粘贴即可"))
    closeClipboard()
  }

  const pasteDenied = session?.paste === "0"

  const badge = STATUS_BADGE[status]

  return (
    <div className="flex h-svh flex-col bg-black">
      <header className="flex h-9 shrink-0 items-center gap-2 border-b border-white/10 px-3 text-xs text-white/80">
        <span className="truncate font-medium">{name || t("远程桌面")}</span>
        <Badge variant={needPick ? "info-light" : badge.variant} size="sm" role="status">
          {needPick ? t("请选择账号") : badge.label}
        </Badge>
        <div className="ml-auto flex items-center gap-1">
          {session && status === "connected" && ee.sessionSharing && (
            <ee.sessionSharing.ShareButton
              sessionId={session.id}
              onOpenChange={(open) => {
                // 关闭后把键盘焦点还给远程桌面
                if (!open) window.setTimeout(() => sinkRef.current?.focus(), 0)
              }}
            />
          )}
          {/* 只有 RDP 支持磁盘映射，文件即远程桌面里映射盘中的文件 */}
          {protocol === "rdp" && session?.fileSystem === "1" && (
            <Button
              size="xs"
              variant="ghost"
              className="text-white/80 hover:bg-white/10 hover:text-white"
              onClick={() => setFilesOpen(true)}
              disabled={status !== "connected"}
            >
              <FolderIcon aria-hidden="true" />
              {t("文件")}
            </Button>
          )}
          <Button
            size="xs"
            variant="ghost"
            className="text-white/80 hover:bg-white/10 hover:text-white"
            onClick={openClipboard}
            disabled={status !== "connected"}
          >
            <ClipboardIcon aria-hidden="true" />
            {t("剪贴板")}
          </Button>
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button
                size="xs"
                variant="ghost"
                className="text-white/80 hover:bg-white/10 hover:text-white"
                disabled={status !== "connected"}
              >
                <KeyboardIcon aria-hidden="true" />
                {t("组合键")}
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end">
              {COMBOS.map((c) => (
                <DropdownMenuItem key={c.label} onSelect={() => sendCombo(c.keys)}>
                  {c.label}
                </DropdownMenuItem>
              ))}
            </DropdownMenuContent>
          </DropdownMenu>
        </div>
      </header>

      <div className="relative min-h-0 flex-1">
        <div ref={displayRef} className="absolute inset-0 overflow-hidden" />
        <SessionWatermark />
        {needPick && (
          <div className="bg-background absolute inset-0 z-20 flex">
            <AccountPicker name={name} options={options} onChoose={choose} />
          </div>
        )}
        {error && (
          <div className="absolute inset-0 flex items-center justify-center p-4">
            <Alert variant="destructive" className="max-w-md">
              <AlertCircleIcon aria-hidden="true" />
              <AlertDescription>{error}</AlertDescription>
              <AlertAction>
                <Button size="sm" variant="outline" onClick={() => window.location.reload()}>
                  <RefreshCwIcon aria-hidden="true" />
                  {t("重新连接")}
                </Button>
              </AlertAction>
            </Alert>
          </div>
        )}
      </div>
      <Dialog open={clipOpen} onOpenChange={(o) => !o && closeClipboard()}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>{t("剪贴板")}</DialogTitle>
            <DialogDescription>
              {t("远程桌面里复制的文字会显示在这里，可选中后复制到本机；在下面粘贴文字后发送，即可在远程桌面中粘贴。")}
            </DialogDescription>
          </DialogHeader>
          <Textarea
            aria-label={t("剪贴板内容")}
            rows={6}
            className="font-mono text-xs"
            value={clipDraft}
            onChange={(e) => setClipDraft(e.target.value)}
            placeholder={t("在此粘贴（Ctrl+V）要发送到远程的文字")}
          />
          {pasteDenied && <p className="text-destructive text-sm">{t("当前授权策略禁止向远程粘贴。")}</p>}
          <DialogFooter>
            <Button variant="outline" onClick={closeClipboard}>
              {t("关闭")}
            </Button>
            <Button onClick={sendClipboard} disabled={pasteDenied || !clipDraft}>
              <SendIcon aria-hidden="true" />
              {t("发送到远程")}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
      {session && (
        <Sheet
          open={filesOpen}
          onOpenChange={(open) => {
            setFilesOpen(open)
            // 关闭后把键盘焦点还给远程桌面
            if (!open) window.setTimeout(() => sinkRef.current?.focus(), 0)
          }}
        >
          <SheetContent className="w-full gap-0 sm:max-w-3xl">
            <SheetHeader>
              <SheetTitle>{t("文件管理")}</SheetTitle>
              <SheetDescription>{t("远程桌面中映射盘里的文件，操作会记录到文件日志。")}</SheetDescription>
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
