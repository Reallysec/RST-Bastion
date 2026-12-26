import { type ReactNode } from "react"

import { t } from "@/lib/i18n"
import {
  ClipboardCheckIcon,
  FileClockIcon,
  FolderIcon,
  HouseIcon,
  KeyRoundIcon,
  LayersIcon,
  MonitorPlayIcon,
  ServerIcon,
  SettingsIcon,
  SquareTerminalIcon,
  ShieldCheckIcon,
  UsersIcon,
  WrenchIcon,
} from "lucide-react"

// ── Types ──

export type NavChild = {
  id: string
  label: string
  to: string
  /** 后端菜单 ID，用于按角色权限过滤 */
  menu: string
  /** 需要的授权功能：未开通时隐藏 */
  feature?: "tickets"
}

export type NavItem = {
  id: string
  label: string
  icon: ReactNode
  to?: string
  menu?: string
  feature?: "tickets"
  badge?: string | number
  children?: NavChild[]
}

// ── Nav Main ──
// menu 与后端 server/service/menu_default_data.go 中的菜单 ID 对应。
// 尚未迁移到新前端的页面暂不列出，迁移一个加一个。

export const NAV_MAIN: NavItem[] = [
  {
    id: "dashboard",
    label: t("控制面板"),
    icon: <HouseIcon aria-hidden="true" />,
    to: "/",
    menu: "dashboard",
  },
  {
    id: "resource",
    label: t("资源管理"),
    icon: <LayersIcon aria-hidden="true" />,
    children: [
      { id: "asset", label: t("资产管理"), to: "/assets", menu: "asset" },
      { id: "credential", label: t("授权凭证"), to: "/credentials", menu: "credential" },
      { id: "command", label: t("动态指令"), to: "/resource/commands", menu: "command" },
      { id: "access-gateway", label: t("接入网关"), to: "/resource/gateways", menu: "access-gateway" },
    ],
  },
  {
    id: "session-audit",
    label: t("会话审计"),
    icon: <MonitorPlayIcon aria-hidden="true" />,
    children: [
      { id: "online-session", label: t("在线会话"), to: "/sessions/online", menu: "online-session" },
      { id: "offline-session", label: t("历史会话"), to: "/sessions/history", menu: "offline-session" },
    ],
  },
  {
    id: "log-audit",
    label: t("日志审计"),
    icon: <FileClockIcon aria-hidden="true" />,
    children: [
      { id: "login-log", label: t("登录日志"), to: "/audit/login-logs", menu: "login-log" },
      { id: "storage-log", label: t("文件日志"), to: "/audit/storage-logs", menu: "storage-log" },
      { id: "session-command", label: t("命令日志"), to: "/audit/command-logs", menu: "session-command" },
      { id: "operation-log", label: t("操作日志"), to: "/audit/operation-logs", menu: "operation-log" },
      { id: "password-change-log", label: t("改密日志"), to: "/audit/password-change-logs", menu: "password-change-log" },
      { id: "sql-log", label: t("SQL 日志"), to: "/audit/sql-logs", menu: "sql-log" },
    ],
  },
  {
    id: "ops",
    label: t("系统运维"),
    icon: <WrenchIcon aria-hidden="true" />,
    children: [
      { id: "job", label: t("计划任务"), to: "/ops/jobs", menu: "job" },
      { id: "storage", label: t("磁盘空间"), to: "/ops/storages", menu: "storage" },
      { id: "monitoring", label: t("系统监控"), to: "/ops/monitoring", menu: "monitoring" },
    ],
  },
  {
    id: "security",
    label: t("安全策略"),
    icon: <ShieldCheckIcon aria-hidden="true" />,
    children: [
      { id: "access-security", label: t("访问安全"), to: "/security/access", menu: "access-security" },
      { id: "login-policy", label: t("登录策略"), to: "/security/login-policies", menu: "login-policy" },
    ],
  },
  {
    id: "identity",
    label: t("用户管理"),
    icon: <UsersIcon aria-hidden="true" />,
    children: [
      { id: "user", label: t("用户管理"), to: "/identity/users", menu: "user" },
      { id: "user-group", label: t("用户组"), to: "/identity/user-groups", menu: "user-group" },
      { id: "role", label: t("角色管理"), to: "/identity/roles", menu: "role" },
    ],
  },
  {
    id: "authorised",
    label: t("授权策略"),
    icon: <KeyRoundIcon aria-hidden="true" />,
    children: [
      { id: "strategy", label: t("授权策略"), to: "/authorised/strategies", menu: "strategy" },
      { id: "command-filter", label: t("命令过滤"), to: "/authorised/command-filters", menu: "command-filter" },
    ],
  },
  // 菜单项由企业版登记，社区版没有子项，不显示这一组
  {
    id: "ticket",
    label: t("工单审批"),
    icon: <ClipboardCheckIcon aria-hidden="true" />,
    children: [],
  },
  {
    id: "setting",
    label: t("系统设置"),
    icon: <SettingsIcon aria-hidden="true" />,
    to: "/settings",
    menu: "setting",
  },
]

// ── 普通用户工作台 ──
// 普通用户（type=user）没有角色菜单，只能访问被授权的资产、自己的指令与自己的文件空间。

export const WORKER_NAV: NavItem[] = [
  { id: "my-assets", label: t("我的资产"), icon: <ServerIcon aria-hidden="true" />, to: "/my/assets" },
  { id: "my-commands", label: t("我的指令"), icon: <SquareTerminalIcon aria-hidden="true" />, to: "/my/commands" },
  { id: "my-files", label: t("我的文件"), icon: <FolderIcon aria-hidden="true" />, to: "/my/files" },
]
