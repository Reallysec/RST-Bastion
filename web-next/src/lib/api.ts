// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { t, translateMessage } from "@/lib/i18n"

// 后端统一返回 HTTP 200 + { code, message, data }，code === 1 为成功。
export type ApiEnvelope<T> = { code: number; message: string; data: T }

export type Page<T> = { total: number; items: T[] }

export class ApiError extends Error {
  readonly code: number
  readonly data: unknown
  constructor(code: number, message: string, data?: unknown) {
    // 后端返回的中文提示按词典翻译（src/locales/en/server.ts），没有对应条目时原样显示
    super(message ? translateMessage(message) : t("请求失败"))
    this.code = code
    this.data = data
  }
}

const TOKEN_KEY = "X-Auth-Token"

// 接口用请求头携带令牌；WebSocket 与原生下载由服务端下发的 HttpOnly Cookie 认证（server/api/token_cookie.go），令牌不进 URL。
export const tokenStore = {
  key: TOKEN_KEY,
  get: () => {
    try {
      return localStorage.getItem(TOKEN_KEY)
    } catch {
      return null
    }
  },
  set: (token: string) => {
    try {
      localStorage.setItem(TOKEN_KEY, token)
    } catch {
      /* 隐私模式下忽略 */
    }
  },
  clear: () => {
    try {
      localStorage.removeItem(TOKEN_KEY)
    } catch {
      /* ignore */
    }
  },
}

const ORG_KEY = "org-id"

// 多组织（docs/MULTI_ORG.md 3.3）：接口请求带 X-Org-Id（"all" 为全部组织只读视图）；
// WebSocket 与原生下载不能带请求头，改用查询参数 orgId。没有选择时后端使用用户的默认组织。
// 每个标签页在内存里保存自己的当前组织（打开时取 localStorage 中最近的选择）：其他标签页切换组织
// 不影响本页之后的请求，否则本页打开着的表单会把数据写进另一个组织
function readSavedOrg() {
  try {
    return localStorage.getItem(ORG_KEY)
  } catch {
    return null
  }
}

let currentOrg: string | null = readSavedOrg()

export const orgStore = {
  key: ORG_KEY,
  get: () => currentOrg,
  set: (orgId: string) => {
    currentOrg = orgId
    try {
      localStorage.setItem(ORG_KEY, orgId)
    } catch {
      /* 隐私模式下忽略 */
    }
  },
  clear: () => {
    currentOrg = null
    try {
      localStorage.removeItem(ORG_KEY)
    } catch {
      /* ignore */
    }
  },
}

/** 手写 fetch / XHR 时附加的组织请求头 */
export function orgHeader(): Record<string, string> {
  const org = orgStore.get()
  return org ? { "X-Org-Id": org } : {}
}

/** 给浏览器原生下载等不能带请求头的地址追加 orgId 参数 */
export function withOrg(url: string) {
  const org = orgStore.get()
  if (!org) return url
  return `${url}${url.includes("?") ? "&" : "?"}orgId=${encodeURIComponent(org)}`
}

let onUnauthorized: () => void = () => {}
export function setUnauthorizedHandler(fn: () => void) {
  onUnauthorized = fn
}

// 后端要求先修改密码（密码在登录期间过期等）时调用，由 AuthProvider 刷新账号信息并转到改密页
let onPasswordChangeRequired: () => void = () => {}
export function setPasswordChangeHandler(fn: () => void) {
  onPasswordChangeRequired = fn
}

type Query = Record<string, string | number | boolean | undefined | null>

function buildUrl(path: string, query?: Query) {
  const url = new URL(`/api${path}`, window.location.origin)
  for (const [k, v] of Object.entries(query ?? {})) {
    if (v !== undefined && v !== null && v !== "") url.searchParams.set(k, String(v))
  }
  return url.pathname + url.search
}

export async function request<T>(
  method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE",
  path: string,
  options: { query?: Query; body?: unknown; signal?: AbortSignal } = {}
): Promise<T> {
  const headers: Record<string, string> = { "X-Requested-With": "XMLHttpRequest", ...orgHeader() }
  const token = tokenStore.get()
  if (token) headers[TOKEN_KEY] = token
  // 部分旧接口用 c.FormValue 读参数：传 URLSearchParams 时按表单提交，由浏览器设置 Content-Type
  const raw = options.body instanceof URLSearchParams || options.body instanceof FormData
  if (options.body !== undefined && !raw) headers["Content-Type"] = "application/json"

  const res = await fetch(buildUrl(path, options.query), {
    method,
    headers,
    body: options.body === undefined ? undefined : raw ? (options.body as BodyInit) : JSON.stringify(options.body),
    signal: options.signal,
  })
  if (!res.ok) throw new ApiError(res.status, t("服务器错误（{status}）", { status: res.status }))

  const json = (await res.json()) as ApiEnvelope<T>
  // 保存的组织已不能进入（被移出、组织已删除）：后端对每个请求都返回 403，丢掉它。
  // 只有读取按默认组织重试一次；写入不重试，否则会写进用户没有选择的组织
  if (json.code === 403 && headers["X-Org-Id"] && (json.message === "不是该组织的成员" || json.message === "组织不存在")) {
    orgStore.clear()
    if (method === "GET") return request<T>(method, path, options)
  }
  if (json.code === 401) {
    tokenStore.clear()
    onUnauthorized()
  }
  // 需要先改密，或管理员要求先设置多因素认证：刷新账号信息，由 RequireAuth 转到对应页面
  if (json.code === 403 && (json.message?.includes("请先修改密码") || json.message?.includes("请先完成设置"))) onPasswordChangeRequired()
  if (json.code !== 1) throw new ApiError(json.code, json.message, json.data)
  return json.data
}

export const api = {
  get: <T>(path: string, query?: Query, signal?: AbortSignal) => request<T>("GET", path, { query, signal }),
  post: <T>(path: string, body?: unknown) => request<T>("POST", path, { body }),
  put: <T>(path: string, body?: unknown) => request<T>("PUT", path, { body }),
  del: <T>(path: string) => request<T>("DELETE", path),
  /** 表单提交（application/x-www-form-urlencoded） */
  form: <T>(path: string, fields: Record<string, string>) => request<T>("POST", path, { body: new URLSearchParams(fields) }),
}
