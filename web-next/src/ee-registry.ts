// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import type { ComponentType } from "react"
import type { RouteObject } from "react-router"

import type { NavChild, NavItem } from "@/components/blocks/app-shell-1/components/data"
import type { AssetAccount } from "@/features/assets/asset-api"
import type { LoginReviewPending } from "@/features/auth/types"
import type { Feature } from "@/features/settings/use-license"

/** 企业版的计划任务类型 */
export type EeJobType = {
  /** 与后端 Job.Func 一致 */
  func: string
  label: string
  /** 未开通时在下拉框里显示的名称 */
  lockedLabel: string
  feature: Feature
  /** 任务的一个选项，按 key 存进 metadata。required 为没填时的提示，省略表示可以不填 */
  option?: { key: string; label: string; required?: string; Input: ComponentType<EeJobOptionProps> }
}
export type EeJobOptionProps = { id: string; value: string; onChange: (v: string) => void; invalid: boolean }

export type AssetAccountMenuProps = { assetId: string; account: AssetAccount }

/** 会话共享在核心页面里的入口；session.title 是面板标题 */
type SessionPanelProps = { session: { id: string; title: string }; onOpenChange: (open: boolean) => void }
export type EeSessionSharing = {
  /** 接入页面顶栏的「共享」按钮 */
  ShareButton: ComponentType<{ sessionId: string; onOpenChange?: (open: boolean) => void }>
  /** 在线会话列表里的「协作者」按钮，没有加入者时不显示 */
  ParticipantsButton: ComponentType<{ sessionId: string; onClick: () => void }>
  ParticipantsSheet: ComponentType<SessionPanelProps & { canKick: boolean }>
  /** 历史会话的协作记录 */
  ShareEventsSheet: ComponentType<SessionPanelProps>
}

/** 登录需要审批时的等待界面：通过后完成登录并调用 onApproved；驳回、超时或取消时调用 onDone */
export type LoginReviewProps = {
  pending: LoginReviewPending
  onApproved: () => void
  onDone: (error: string | null) => void
}

/** 设置页「通知」里由企业版提供的部分 */
export type EeNotifySettings = {
  /** 通知事件，key 与后端 service.NotifyEvents 一致 */
  events: { key: string; label: string }[]
  /** 高级选项里的数值项，key 为配置项名称 */
  options: { key: string; label: string; placeholder: string; unit: string }[]
}

/** 设置页「登录认证」里的单点登录部分 */
export type SsoSettingsProps = { initial: Record<string, string | boolean>; canEdit: boolean }

/** 企业版接入点：企业页面放在 src/ee/，由 src/ee/register.tsx 默认导出这个对象 */
export type EeRegistration = {
  /** 不需要登录的页面（单点登录回调） */
  publicRoutes?: RouteObject[]
  /** 全屏页面，需要登录，不在应用外壳内 */
  fullscreenRoutes?: RouteObject[]
  /** 应用外壳内的页面，所有用户都能打开 */
  userRoutes?: RouteObject[]
  /** 管理端页面，挂在应用外壳内，只有管理员能打开 */
  adminRoutes?: RouteObject[]
  /** 追加到侧边栏分组末尾的菜单项，键为分组 id（见 NAV_MAIN） */
  nav?: Record<string, NavChild[]>
  /** 「系统设置」前面的一级菜单 */
  navBeforeSetting?: NavItem[]
  /** 追加到普通用户侧边栏末尾的菜单项 */
  workerNav?: NavItem[]
  /** 计划任务里可选的任务类型 */
  jobTypes?: EeJobType[]
  /** 资产账号列表里每个账号的操作菜单 */
  AssetAccountMenu?: ComponentType<AssetAccountMenuProps>
  sessionSharing?: EeSessionSharing
  LoginReview?: ComponentType<LoginReviewProps>
  notifySettings?: EeNotifySettings
  /** 顶栏的组织切换器 */
  OrgSwitcher?: ComponentType
  /** 登录页的单点登录按钮 */
  SsoButtons?: ComponentType<{ remember: boolean }>
  SsoSettings?: ComponentType<SsoSettingsProps>
}

// 社区版没有 src/ee/，匹配结果为空。核心代码不能直接引用 src/ee/
const modules = import.meta.glob<{ default: EeRegistration }>("./ee/register.tsx", { eager: true })

export const ee: EeRegistration = Object.values(modules)[0]?.default ?? {}
