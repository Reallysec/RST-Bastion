// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

export type AccountInfo = {
  id: string
  username: string
  nickname: string
  type: "admin" | "user" | string
  /** 账号来源：local（或空）/ ldap / oidc。外部账号没有本地密码 */
  source?: string
  enableTotp: boolean
  roles: string[] | null
  menus: string[] | null
  /** 必须先修改密码（被要求改密或密码已过期） */
  needChangePassword?: boolean
  passwordPolicy?: PasswordPolicy
  /** 会话页面显示水印 */
  watermark?: boolean
  /** 管理员要求多因素认证但还没有可用的验证方式：只能进入多因素认证设置页 */
  needMfaSetup?: boolean
  /** 已禁止手动删除审计记录：日志和会话页面不显示删除、清空 */
  auditDeleteLocked?: boolean
  /** 所运行版本的源码地址，只有社区版返回 */
  sourceUrl?: string
}

export type PasswordPolicy = {
  minLength: number
  charClasses: number
  expireDays: number
  history: number
  forceChange: boolean
}

export type LoginRequest = {
  username: string
  password: string
  remember: boolean
  totp?: string
}

export type LoginResponse = { token: string; info: AccountInfo }

// 登录需要审批时后端返回 code 102，data 为 LoginReviewPending
export type LoginReviewPending = { ticketId: string; secret: string; deadline: number }

/** 超级管理员的固定 ID（见 server/service/user.go SuperAdminID）：备份、授权、升级只对它开放 */
export const SUPER_ADMIN_ID = "abcdefghijklmnopqrstuvwxyz"

/** 多因素认证方式 */
export type MfaMethod = "totp" | "sms" | "radius" | "webauthn"

/** 密码正确后等待第二因素：凭据、可选方式、短信发往的号码（打码） */
export type MfaChallenge = { ticket: string; methods: MfaMethod[]; phone?: string }

/** 由身份提供方负责认证（含多因素认证）的账号来源 */
export const isIdpSource = (source?: string) => source === "oidc" || source === "wecom" || source === "dingtalk" || source === "feishu"

/** LDAP、OIDC 账号的密码不由本系统管理 */
export const isExternalSource = (source?: string) => !!source && source !== "local"

/** 登录页的公开信息。providers 是已开启的企业微信、钉钉、飞书登录，社区版始终为空 */
export type LoginOptions = { providers: { id: string; label: string }[]; passkey: boolean }
