// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { createBrowserRouter } from "react-router"

import { ee } from "@/ee-registry"
import { t } from "@/lib/i18n"

import { AppShell, type RouteHandle } from "@/components/blocks/app-shell-1/components/app-shell"
import { LoginLogsPage } from "@/features/audit/login-logs-page"
import { OperationLogsPage } from "@/features/audit/operation-logs-page"
import { AssetsPage } from "@/features/assets/assets-page"
import { LoginPage } from "@/features/auth/login-page"
import { CredentialsPage } from "@/features/credentials/credentials-page"
import { DashboardPage } from "@/features/dashboard/dashboard-page"
import { StoragesPage } from "@/features/files/storages-page"
import { CommandsPage } from "@/features/commands/commands-page"
import { GatewaysPage } from "@/features/gateways/gateways-page"
import { JobsPage } from "@/features/jobs/jobs-page"
import { StorageLogsPage } from "@/features/audit/storage-logs-page"
import { CommandLogsPage } from "@/features/audit/command-logs-page"
import { AccessSecurityPage } from "@/features/security/access-security-page"
import { LoginPoliciesPage } from "@/features/security/login-policies-page"
import { SettingsPage } from "@/features/settings/settings-page"
import { ProfilePage } from "@/features/profile/profile-page"
import { RolesPage } from "@/features/identity/roles-page"
import { StrategiesPage } from "@/features/identity/strategies-page"
import { CommandFiltersPage } from "@/features/identity/command-filters-page"
import { UserGroupsPage } from "@/features/identity/user-groups-page"
import { UsersPage } from "@/features/identity/users-page"
import { SessionsPage } from "@/features/sessions/sessions-page"
import { MyAssetsPage } from "@/features/worker/my-assets-page"
import { MyFilesPage } from "@/features/worker/my-files-page"
import { AdminOnly } from "./admin-only"
import { NotFound } from "./not-found"
import { RequireAuth } from "./require-auth"
import { ChangePasswordPage } from "@/features/auth/change-password-page"
import { MfaSetupPage } from "@/features/auth/mfa-setup-page"
import { Root } from "./root"

const crumb = (label: string): RouteHandle => ({ crumb: label })

export const router = createBrowserRouter([
  {
    element: <Root />,
    // 首屏命中按需加载的路由时，模块加载完成前不渲染任何内容（避免开发模式的 HydrateFallback 警告）
    hydrateFallbackElement: null,
    children: [
      { path: "/login", element: <LoginPage /> },
      ...(ee.publicRoutes ?? []),
      {
        element: <RequireAuth />,
        children: [
          { path: "change-password", element: <ChangePasswordPage /> },
          { path: "mfa-setup", element: <MfaSetupPage /> },
          // 接入、回放、监控页面全屏显示，不使用应用外壳；体积较大，按需加载
          {
            path: "access/terminal",
            lazy: () => import("@/features/access/terminal-page").then((m) => ({ Component: m.TerminalPage })),
          },
          {
            path: "access/desktop",
            lazy: () => import("@/features/access/desktop-page").then((m) => ({ Component: m.DesktopPage })),
          },
          {
            path: "audit/playback",
            lazy: () => import("@/features/sessions/playback-page").then((m) => ({ Component: m.PlaybackPage })),
          },
          {
            path: "ops/batch-exec",
            lazy: () => import("@/features/commands/batch-exec-page").then((m) => ({ Component: m.BatchExecPage })),
          },
          {
            path: "audit/monitor",
            lazy: () => import("@/features/sessions/monitor-page").then((m) => ({ Component: m.MonitorPage })),
          },
          // 数据库访问
          {
            path: "access/database",
            lazy: () => import("@/features/database/db-console-page").then((m) => ({ Component: m.DbConsolePage })),
          },
          ...(ee.fullscreenRoutes ?? []),
          {
            element: <AppShell />,
            children: [
              // 普通用户的工作台与个人中心
              { path: "my/assets", element: <MyAssetsPage />, handle: crumb(t("我的资产")) },
              { path: "my/commands", element: <CommandsPage scope="worker" key="worker" />, handle: crumb(t("我的指令")) },
              { path: "my/files", element: <MyFilesPage />, handle: crumb(t("我的文件")) },
              { path: "profile", element: <ProfilePage />, handle: crumb(t("个人中心")) },
              ...(ee.userRoutes ?? []),
              // 管理端页面：普通用户进入时转到“我的资产”
              {
                element: <AdminOnly />,
                children: [
                  { index: true, element: <DashboardPage />, handle: crumb(t("控制面板")) },
                  { path: "assets", element: <AssetsPage />, handle: crumb(t("资产管理")) },
                  { path: "credentials", element: <CredentialsPage />, handle: crumb(t("授权凭证")) },
                  { path: "sessions/online", element: <SessionsPage kind="online" key="online" />, handle: crumb(t("在线会话")) },
                  { path: "sessions/history", element: <SessionsPage kind="history" key="history" />, handle: crumb(t("历史会话")) },
                  { path: "audit/login-logs", element: <LoginLogsPage />, handle: crumb(t("登录日志")) },
                  { path: "resource/commands", element: <CommandsPage key="admin" />, handle: crumb(t("动态指令")) },
                  { path: "resource/gateways", element: <GatewaysPage />, handle: crumb(t("接入网关")) },
                  { path: "audit/storage-logs", element: <StorageLogsPage />, handle: crumb(t("文件日志")) },
                  { path: "audit/command-logs", element: <CommandLogsPage />, handle: crumb(t("命令日志")) },
                  { path: "audit/operation-logs", element: <OperationLogsPage />, handle: crumb(t("操作日志")) },
                  {
                    path: "audit/password-change-logs",
                    lazy: () => import("@/features/audit/password-change-logs-page").then((m) => ({ Component: m.PasswordChangeLogsPage })),
                    handle: crumb(t("改密日志")),
                  },
                  { path: "ops/jobs", element: <JobsPage />, handle: crumb(t("计划任务")) },
                  { path: "ops/storages", element: <StoragesPage />, handle: crumb(t("磁盘空间")) },
                  {
                    path: "ops/monitoring",
                    lazy: () => import("@/features/monitoring/monitoring-page").then((m) => ({ Component: m.MonitoringPage })),
                    handle: crumb(t("系统监控")),
                  },
                  { path: "security/access", element: <AccessSecurityPage />, handle: crumb(t("访问安全")) },
                  { path: "security/login-policies", element: <LoginPoliciesPage />, handle: crumb(t("登录策略")) },
                  { path: "settings", element: <SettingsPage />, handle: crumb(t("系统设置")) },
                  { path: "identity/users", element: <UsersPage />, handle: crumb(t("用户管理")) },
                  { path: "identity/user-groups", element: <UserGroupsPage />, handle: crumb(t("用户组")) },
                  { path: "identity/roles", element: <RolesPage />, handle: crumb(t("角色管理")) },
                  { path: "authorised/strategies", element: <StrategiesPage />, handle: crumb(t("授权策略")) },
                  { path: "authorised/command-filters", element: <CommandFiltersPage />, handle: crumb(t("命令过滤")) },
                  // 数据库访问
                  {
                    path: "audit/sql-logs",
                    lazy: () => import("@/features/database/sql-logs-page").then((m) => ({ Component: m.SqlLogsPage })),
                    handle: crumb(t("SQL 日志")),
                  },
                  ...(ee.adminRoutes ?? []),
                ],
              },
              { path: "*", element: <NotFound /> },
            ],
          },
        ],
      },
    ],
  },
])
