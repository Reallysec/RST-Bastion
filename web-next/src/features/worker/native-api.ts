// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import type { MfaProof } from "@/features/profile/mfa-section"
import { api } from "@/lib/api"

// 原生客户端连接令牌（后端 server/api/native_client.go）

export type NativeProtocol = "ssh" | "sftp"

export type NativeIssued = {
  username: string
  secret: string
  protocol: NativeProtocol
  /** 为空时用浏览器访问的主机名 */
  host: string
  port: number
  expiresAt: string
  /** 剩余秒数 */
  expiresIn: number
  maxUses: number
  assetName: string
  account: string
}

export const nativeApi = {
  info: () => api.get<{ enabled: boolean; host: string; port: number }>("/worker/native-client"),
  issue: (assetId: string, body: { accountId: string; protocol: NativeProtocol; mfa?: MfaProof }) =>
    api.post<NativeIssued>(`/worker/assets/${encodeURIComponent(assetId)}/native-tokens`, body),
  revoke: (name: string) => api.del<void>(`/worker/native-tokens/${encodeURIComponent(name)}`),
}

/** 连接命令与链接（IPv6 地址在 URL 里加方括号） */
export function nativeCommands(t: NativeIssued, fallbackHost: string) {
  const host = t.host || fallbackHost
  const urlHost = host.includes(":") ? `[${host}]` : host
  const target = `${t.username}@${host}`
  if (t.protocol === "sftp") {
    return {
      link: `sftp://${t.username}@${urlHost}:${t.port}/`,
      commands: [
        { id: "sftp", label: "OpenSSH sftp", text: `sftp -P ${t.port} ${target}` },
        // 只支持基于 SFTP 的 scp（OpenSSH 9.0 起默认），不支持旧的 scp 协议（-O）
        { id: "scp", label: "scp (OpenSSH 9.0+)", text: `scp -P ${t.port} <file> ${target}:` },
        { id: "url", label: "WinSCP / FileZilla", text: `sftp://${t.username}@${urlHost}:${t.port}/` },
      ],
    }
  }
  return {
    link: `ssh://${t.username}@${urlHost}:${t.port}`,
    commands: [
      { id: "ssh", label: "OpenSSH", text: `ssh -p ${t.port} ${target}` },
      { id: "putty", label: "PuTTY", text: `putty -ssh -P ${t.port} ${target}` },
      { id: "url", label: "Xshell / SecureCRT", text: `ssh://${t.username}@${urlHost}:${t.port}` },
    ],
  }
}
