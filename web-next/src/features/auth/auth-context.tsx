// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react"
import { useQuery, useQueryClient } from "@tanstack/react-query"
import { useNavigate } from "react-router"

import { api, orgStore, setPasswordChangeHandler, setUnauthorizedHandler, tokenStore } from "@/lib/api"
import type { AccountInfo, LoginRequest, LoginResponse } from "./types"

type AuthState = {
  user: AccountInfo | null
  isLoading: boolean
  /** 当前用户是否拥有某个菜单权限（超级管理员拥有全部菜单） */
  can: (menu: string) => boolean
  login: (req: LoginRequest) => Promise<void>
  /** 多因素认证、通行密钥登录成功后保存登录结果 */
  acceptLogin: (res: LoginResponse) => void
  logout: () => Promise<void>
}

const AuthContext = createContext<AuthState | null>(null)

export function AuthProvider({ children }: { children: ReactNode }) {
  const queryClient = useQueryClient()
  const navigate = useNavigate()
  // 令牌同时放进 React 状态：登录/失效时触发重新渲染，并作为查询键的一部分，
  // 保证换了令牌就是一条全新的查询，不会复用失效令牌留下的查询状态。
  const [token, setToken] = useState<string | null>(() => tokenStore.get())

  const { data, isLoading } = useQuery({
    queryKey: ["account", "info", token],
    queryFn: () => api.get<AccountInfo>("/account/info"),
    enabled: token !== null,
    retry: false,
    staleTime: 60_000,
  })

  useEffect(() => {
    setPasswordChangeHandler(() => {
      void queryClient.invalidateQueries({ queryKey: ["account", "info"] })
    })
  }, [queryClient])

  useEffect(() => {
    setUnauthorizedHandler(() => {
      setToken(null)
      // 401 发生在某个查询的执行过程中，不能同步清空缓存（会让该查询永远停在“加载中”），
      // 放到下一个任务里再清理。
      window.setTimeout(() => queryClient.clear(), 0)
      navigate("/login", { replace: true })
    })
  }, [navigate, queryClient])

  // 其他标签页登录或退出时同步：请求读的是 localStorage 里的令牌，界面状态不同步会以另一个身份显示旧菜单
  useEffect(() => {
    const onStorage = (e: StorageEvent) => {
      // 其他标签页切换了组织：本页继续使用自己的组织（orgStore 按标签页保存在内存中），不受影响
      if (e.key === orgStore.key) return
      if (e.key !== null && e.key !== tokenStore.key) return
      const next = tokenStore.get()
      setToken(next)
      queryClient.clear()
      if (!next) navigate("/login", { replace: true })
    }
    window.addEventListener("storage", onStorage)
    return () => window.removeEventListener("storage", onStorage)
  }, [navigate, queryClient])

  const accept = useCallback(
    (res: LoginResponse) => {
      tokenStore.set(res.token)
      queryClient.setQueryData(["account", "info", res.token], res.info)
      setToken(res.token)
    },
    [queryClient]
  )

  const login = useCallback(async (req: LoginRequest) => accept(await api.post<LoginResponse>("/login", req)), [accept])

  const logout = useCallback(async () => {
    try {
      await api.post("/account/logout")
    } catch {
      // 令牌已过期或已被吊销时服务端返回 401，本地照样退出（原实现把错误抛给调用方，造成未处理的 Promise 拒绝）
    } finally {
      tokenStore.clear()
      // 当前组织跟随账号，退出后不留给下一个登录的人
      orgStore.clear()
      setToken(null)
      queryClient.clear()
      navigate("/login", { replace: true })
    }
  }, [navigate, queryClient])

  const value = useMemo<AuthState>(() => {
    const user = token ? (data ?? null) : null
    const menus = new Set(user?.menus ?? [])
    return {
      user,
      isLoading: token !== null && isLoading,
      can: (menu) => menus.has(menu),
      login,
      acceptLogin: accept,
      logout,
    }
  }, [token, data, isLoading, login, accept, logout])

  return <AuthContext value={value}>{children}</AuthContext>
}

export function useAuth() {
  const ctx = useContext(AuthContext)
  if (!ctx) throw new Error("useAuth must be used inside AuthProvider")
  return ctx
}
