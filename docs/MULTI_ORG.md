# 多组织与系统/组织角色（RBAC）

企业版功能，授权键 `multi_org`。没有该授权时只有一个「默认组织」，所有行为与之前一致。

## 1. 数据模型

### 1.1 组织与成员

| 表 | 说明 |
| --- | --- |
| `organizations` | 组织：`id`、`name`、`description`、`created`。默认组织的 ID 固定为 `default`，不能删除 |
| `org_members` | 组织成员：`org_id` + `user_id` 唯一。用户是全局的，通过成员关系加入一个或多个组织 |
| `users.default_org_id` | 用户的默认组织（登录后、内置 SSH、API 令牌未指定组织时使用） |

原有的 `tenants`（只有超级管理员可用、没有任何数据隔离、控制台没有页面）被 `organizations` 取代：迁移时把 `tenants` 的行按原 ID 复制到 `organizations`，`/tenants` 接口删除。

### 1.2 按组织隔离的表（带 `org_id`，由统一的作用域插件强制过滤）

| 表 | 说明 |
| --- | --- |
| `assets` | 资产 |
| `asset_accounts` | 资产账号 |
| `asset_nodes` | 资产节点树 |
| `credentials` | 凭证 |
| `access_gateways` | 接入网关 |
| `strategies` | 授权策略 |
| `command_filters` | 命令过滤器 |
| `authorised` | 资产授权 |
| `user_groups` | 用户组（组属于组织，成员必须是该组织的成员） |
| `commands` | 快捷命令 |
| `sessions` | 会话（在线、历史、录像） |
| `session_commands` | 命令记录 |
| `session_shares` | 会话共享 |
| `db_statements` | 数据库语句审计 |
| `jobs` | 计划任务 |
| `ops_files`、`playbooks`、`ops_runs` | 文件分发、剧本、执行记录 |
| `account_templates`、`account_change_records`、`discovered_accounts` | 账号自动化 |
| `tickets`、`approval_rules` | 工单、审批规则 |
| `operation_logs` | 操作日志（每行记录所在组织；系统审计员可跨组织查看） |

### 1.3 随父表隔离的子表（不加 `org_id`，只能经已校验组织的父对象访问）

`asset_attributes`、`asset_node_refs`、`command_filter_rules`、`user_group_members`、`job_logs`、`ticket_approvers`、`ops_run_results`、`account_template_targets`、`session_share_events`、`recording_objects`、`roles_menus_ref`。

直接按 ID 访问子表的接口（如 `/command-filter-rules/:id`）先在当前组织内查父对象，查不到即 404。

### 1.4 全局表

`users`、`user_public_keys`、`password_histories`、`webauthn_credentials`、`properties`（系统设置）、`license_states`、`upgrade_logs`、`access_securities`（访问安全）、`login_policies` / `login_policies_ref` / `time_periods`、`login_logs`、`password_change_logs`、`storages` / `storage_logs`（个人文件空间按用户全局）、`known_hosts`、`object_storage_configs`、`notifications`（按接收人）、`access_token`、`share_sessions`、`organizations`、`org_members`。

全局表对应的管理菜单是「系统级菜单」，只有系统级角色能用（见 2.3）。系统设置不做按组织覆盖。

### 1.5 角色

| 表 | 新增列 | 含义 |
| --- | --- | --- |
| `roles` | `org_id` | 空：内置/共享角色，所有组织都能分配；非空：该组织的自定义角色 |
| `users_roles_ref` | `org_id` | 空：系统级分配（在所有组织生效，可含系统级菜单）；非空：只在该组织生效 |

所有新增或修改的模型使用 `primaryKey;type:varchar(36)` 与 `type:varchar(36);index`。

## 2. 角色

### 2.1 系统角色（`users_roles_ref.org_id = ''`）

| 角色 | 对应 |
| --- | --- |
| 系统管理员 | 超级管理员，或系统级分配了内置角色 `system-administrator`（全部菜单） |
| 系统审计员 | 系统级分配了内置角色 `audit-administrator` |
| 用户 | 没有系统级角色 |

持有任何系统级角色的用户称为「系统级用户」：可以进入任何组织（不需要成员关系）。系统管理员和系统审计员还可以选择「全部组织」视图（只读，见 3.2）。

### 2.2 组织角色（`users_roles_ref.org_id = <组织>`）

| 角色 | 说明 |
| --- | --- |
| 组织管理员 `org-administrator` | 内置，组织内全部菜单（不含系统级菜单） |
| 组织审计员 `org-auditor` | 内置，组织内的会话、命令记录、操作日志、数据库审计 |
| 组织用户 | 组织成员但没有组织角色：只能接入被授权的资产、提交工单 |
| 自定义角色 | 组织管理员在本组织内用现有菜单权限树创建，`roles.org_id` = 本组织 |

### 2.3 与现有机制的对应

- `roles` / `roles_menus_ref` 的菜单权限树不变。`mw.Auth` 计算「有效角色」= 系统级分配 + 当前组织的分配，再按菜单判断路由权限。组织级分配不授予系统级菜单（组织管理、系统设置、授权许可、升级、备份、访问安全、登录策略、登录日志、改密日志、文件空间、对象存储、全局用户的增删）。
- `mw.Admin` 仍检查 `users.type = admin`。给用户分配含菜单的组织角色时，若其类型是普通用户则改为管理员，使其能进入管理控制台（与原来「管理员 + 角色」的模型一致）。
- `UserService.CanAccessAllAssets(ctx, user)` 改为按当前组织计算：超级管理员，或有效角色中含「资产管理-接入」菜单；含义变为「可以接入本组织的任意资产」。资产本身由作用域插件限定在当前组织，所以不可能接入其他组织的资产。
- 用户接口 `/users` 中的 `roles` 字段只表示系统级角色，只有系统级用户能设置；组织角色通过 `/org-members` 管理。

## 3. 组织上下文

### 3.1 选择当前组织

每个已登录请求在 `mw.Auth` 中确定当前组织：

1. 读请求头 `X-Org-Id`（WebSocket 与下载链接用查询参数 `orgId`）。
2. 没有时用 `users.default_org_id`，再没有时用该用户第一个成员组织；系统级用户没有成员关系时用默认组织。
3. 校验：普通用户必须是该组织成员，系统级用户可进入任何存在的组织；否则 403。
4. 未开通 `multi_org` 时忽略请求头，当前组织固定为默认组织（见第 6 节）。

确定后写入请求的 `context.Context`（`orgctx.WithOrg`），并放到 `echo.Context` 的 `orgId`。

### 3.2 全部组织视图

`X-Org-Id: all` 只允许系统管理员、系统审计员使用，且只允许 GET 请求，用于跨组织查看会话、日志等。作用域插件在该模式下不过滤查询，但拒绝一切写入。

### 3.3 控制台

顶部栏增加组织切换器（开通 `multi_org` 且可选组织多于一个时显示）。当前组织存于 `localStorage`，所有请求带 `X-Org-Id`；切换后清空 TanStack Query 缓存（查询键不必逐个加组织前缀，`queryClient.clear()` 后重新拉取），并跳回首页，避免停留在其他组织对象的详情页。

## 4. 强制隔离：统一的作用域插件

`server/common/orgctx`（plugin.go）注册一个 gorm 插件，对 1.2 中的表：

- 查询、更新、删除：从 `Statement.Context` 取组织，自动追加 `<表>.org_id = ?`。
- 新建：`org_id` 为空时填入当前组织；不为空且与当前组织不同则报错。更新不能把行改到其他组织；删除只追加条件。
- 上下文里**没有组织**时返回 `orgctx.ErrNoOrg`（失败即拒绝）。没有任何代码路径能「忘记」加条件。
- 不按组织过滤只能通过显式的 `orgctx.System(ctx)`：用于后台任务（计划任务、清理、会话回写）、启动迁移和系统级接口。新建时 `System` 上下文必须显式给出 `org_id`，否则报错。
- `baseRepository.GetDB` 改为 `db.WithContext(c)`，使上下文进入 gorm。
- 原始 SQL（`Raw` / `Exec`）不经过插件：逐个审计，作用于 1.2 表的原始 SQL 手工加 `org_id` 条件，或改为结构化查询。

API 层不再使用 `context.TODO()`，统一用 `c.Request().Context()`（带组织）。后台路径使用 `orgctx.WithOrg(ctx, 对象.OrgId)` 或 `orgctx.System(ctx)`。

## 5. 跨模块路径

| 路径 | 处理 |
| --- | --- |
| 会话、录像、实时监控 | `sessions.org_id` 取自资产所在组织。列表、回放、监控、断开都在当前组织内查会话；会话回写（状态、录像、命令数）在后台用会话自身的组织 |
| 资产授权与授权选择 | `authorised` 按组织隔离；`AuthorisedCandidates` / `PickAuthorised` 在当前组织内查；授权的用户必须是本组织成员，用户组属于本组织 |
| 工单审批人与审批规则 | 工单、规则带 `org_id`；审批人只能是该组织成员或系统级用户；审批接口在当前组织内查工单，跨组织审批查不到工单 |
| 通知 | 通知按接收人全局保存；接收人从工单所在组织的审批人或管理员中选出 |
| 命令复核与告警 | 复核工单建在会话所在组织；告警发给该组织的管理员和系统管理员 |
| 数据库代理令牌 | 令牌签发时记录组织；连接时以令牌的组织作为上下文 |
| 原生客户端令牌 | 同上 |
| 会话共享 | 被邀请人必须是会话所在组织的成员（或系统级用户）；可邀请的用户列表只列本组织成员 |
| 计划任务与剧本 | 按组织隔离；定时执行在任务自己的组织上下文中进行 |
| 账号自动化 | 模板、记录、发现的账号按组织隔离；执行在模板所在组织 |
| LDAP / OIDC / 企业微信 / 钉钉 / 飞书 自动建号 | 新用户加入系统设置 `jit-default-org`（默认是默认组织），不分配组织角色 |
| 备份与恢复 | 导出包含组织、成员、各表的 `org_id`；恢复时每行回到自己的组织，缺少 `org_id` 的旧备份数据归入默认组织；未开通 `multi_org` 时只恢复默认组织的数据 |
| 审计日志 | 操作日志每行带 `org_id`；登录日志、改密日志是全局的，只有系统级用户能看；系统审计员用「全部组织」视图看所有组织 |
| 内置 SSH 资产列表 | 用户在多个组织时先选择组织（只有一个时直接进入），资产列表在所选组织内查授权 |
| API 令牌 | 令牌属于用户；请求可带 `X-Org-Id`，否则用用户的默认组织，同样校验成员关系 |

## 6. 授权失效

选择更安全的方案：**只保留默认组织**。

- 没有 `multi_org` 授权（从未开通或已过期）时，所有请求的当前组织固定为默认组织，`X-Org-Id` 和「全部组织」被忽略；其他组织的数据原样保留，不能查看也不能修改，重新授权后恢复。
- 不能新建组织；组织管理页只读。默认组织内的成员、组织角色照常使用。
- 社区版不含多组织管理：固定使用默认组织，没有组织管理、组织成员页面和切换器，对应接口返回 404。从企业版换过来后，默认组织内已分配的组织角色仍然生效，不需要的先在「组织成员」里收回。
- 新建用户自动加入默认组织（与之前「所有用户都能被授权」的行为一致）。
- 不选「系统管理员跨组织只读」，因为它需要在授权失效后继续保留一个跨组织的访问通道，容易被误用为绕过隔离的路径。

## 7. 迁移

启动时 `OrgService.Migrate()`，在 MySQL 与 SQLite 上都是幂等的：

1. 创建默认组织（ID `default`，名称「默认组织」）；`tenants` 中的行按原 ID 复制过来（已存在则跳过）。
2. 每次启动：`UPDATE <1.2 表> SET org_id = 'default' WHERE org_id = '' OR org_id IS NULL`。
3. 只执行一次（属性 `org-migration` = `1`）：所有用户加入默认组织（`INSERT ... SELECT` 跳过已存在的）、`default_org_id` 为空的设为 `default`；已有的 `users_roles_ref` 保持 `org_id = ''`，即现有管理员都成为系统级角色持有者，权限与之前完全一致。
4. 创建内置组织角色 `org-administrator`、`org-auditor`。

## 8. 前端

- 顶部栏组织切换器；`api` 客户端带 `X-Org-Id`。
- 系统设置下「组织管理」页（系统级用户）：组织列表、新建、编辑、删除（只能删除空组织）。
- 「组织成员」页（组织管理员）：成员列表、添加成员、分配组织角色、移出。
- 「角色」页：组织内只显示内置角色与本组织自定义角色。
- 英文文案放在 `web-next/src/locales/en/*.ts`。

## 9. 默认值

| 项 | 默认 |
| --- | --- |
| 默认组织 ID / 名称 | `default` / 默认组织 |
| 自动建号加入的组织 | 默认组织（系统设置 `jit-default-org`） |
| 当前组织 | 请求头 → 用户默认组织 → 第一个成员组织 → 默认组织（系统级用户） |
| 删除组织 | 只能删除没有任何隔离数据的组织；默认组织不能删除 |
| 授权失效 | 只保留默认组织 |
| 全部组织视图 | 仅系统管理员、系统审计员，只读 |
