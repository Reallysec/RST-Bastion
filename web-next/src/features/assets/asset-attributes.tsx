// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { useQuery } from "@tanstack/react-query"

import {
  Field,
  FieldContent,
  FieldDescription,
  FieldError,
  FieldGroup,
  FieldLabel,
  FieldLegend,
  FieldSet,
} from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { Textarea } from "@/components/ui/textarea"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Switch } from "@/components/ui/switch"
import { api } from "@/lib/api"
import { t } from "@/lib/i18n"
import type { Protocol } from "./asset-api"

/**
 * 资产的协议扩展属性（后端 asset_attributes 表，名称见 server/common/nt/const.go）。
 * 后端保存时按协议整体重建属性，所以表单必须提交该协议的全部属性，否则会被清空。
 */
export type Attrs = Record<string, string>

type Kind = "text" | "number" | "password" | "switch" | "select" | "storage"
type AttrField = {
  name: string
  label: string
  kind?: Kind
  placeholder?: string
  description?: string
  options?: { value: string; label: string }[]
  /** 只有某个开关打开时才显示 */
  showIf?: string
  required?: boolean
  multiline?: boolean
}
type Section = { title: string; fields: AttrField[] }

const DEFAULT = "__default__"
const COLOR_DEPTH = [
  { value: "16", label: t("低色（16 位）") },
  { value: "24", label: t("真彩（24 位）") },
  { value: "32", label: t("真彩（32 位）") },
  { value: "8", label: t("256 色") },
]
const TERMINAL_DISPLAY: Section = {
  title: t("终端显示"),
  fields: [
    {
      name: "color-scheme",
      label: t("配色方案"),
      kind: "select",
      options: [
        { value: "gray-black", label: t("黑底灰字") },
        { value: "green-black", label: t("黑底绿字") },
        { value: "white-black", label: t("黑底白字") },
        { value: "black-white", label: t("白底黑字") },
      ],
    },
    { name: "font-name", label: t("字体名称"), placeholder: t("为空时使用默认字体") },
    {
      name: "font-size",
      label: t("字体大小"),
      kind: "number",
      placeholder: t("8-96，为空时使用默认大小"),
    },
    {
      name: "backspace",
      label: t("退格键映射"),
      kind: "select",
      options: [
        { value: "127", label: t("删除键（Ctrl-?）") },
        { value: "8", label: t("退格键（Ctrl-H）") },
      ],
    },
    {
      name: "terminal-type",
      label: t("终端类型"),
      kind: "select",
      options: ["ansi", "linux", "vt100", "vt220", "xterm", "xterm-256color"].map((v) => ({ value: v, label: v })),
    },
  ],
}

/** 放在主表单里的属性（Kubernetes 没有账号，靠这几项定位容器） */
export const MAIN_ATTRS: Partial<Record<Protocol, Section>> = {
  kubernetes: {
    title: t("容器"),
    fields: [
      {
        name: "namespace",
        label: t("命名空间"),
        placeholder: t("为空时使用 default"),
      },
      {
        name: "pod",
        label: "Pod",
        placeholder: t("要连接的 Pod 名称"),
        required: true,
      },
      { name: "container", label: t("容器"), placeholder: t("为空时使用第一个容器") },
    ],
  },
  mysql: dbSection(t("为空时不选择数据库")),
  postgresql: dbSection(t("为空时与用户名相同")),
  redis: dbSection(t("库编号，为空时使用 0")),
}

/** 数据库资产：默认库与到数据库的 TLS（为空不加密） */
function dbSection(placeholder: string): Section {
  return {
    title: t("数据库"),
    fields: [
      { name: "db-database", label: t("默认数据库"), placeholder },
      {
        name: "db-tls",
        label: "TLS",
        kind: "select",
        options: [
          { value: "require", label: t("加密，不校验证书") },
          { value: "verify", label: t("加密并校验证书") },
        ],
        description: t("默认不加密"),
      },
    ],
  }
}

export const ADVANCED_ATTRS: Record<Protocol, Section[]> = {
  mysql: [
    {
      title: t("认证"),
      fields: [
        {
          name: "db-public-key",
          label: t("服务器公钥"),
          multiline: true,
          placeholder: "-----BEGIN PUBLIC KEY-----",
          description: t("PEM 格式。TLS 未校验证书时用它加密密码"),
        },
      ],
    },
  ],
  postgresql: [
    {
      title: t("认证"),
      fields: [
        {
          name: "db-allow-md5",
          label: t("未加密时允许 MD5"),
          kind: "switch",
          description: t("不安全：MD5 应答可被截获后离线猜解密码。仅在数据库无法使用 SCRAM-SHA-256 且不能开启 TLS 时打开"),
        },
      ],
    },
  ],
  redis: [],
  ssh: [
    {
      title: t("SOCKS 代理"),
      fields: [
        {
          name: "socks-proxy-enable",
          label: t("使用 SOCKS 代理"),
          kind: "switch",
        },
        {
          name: "socks-proxy-host",
          label: t("代理地址"),
          showIf: "socks-proxy-enable",
          required: true,
        },
        {
          name: "socks-proxy-port",
          label: t("代理端口"),
          kind: "number",
          showIf: "socks-proxy-enable",
          required: true,
        },
        {
          name: "socks-proxy-username",
          label: t("代理账号"),
          placeholder: t("没有可不填"),
          showIf: "socks-proxy-enable",
        },
        {
          name: "socks-proxy-password",
          label: t("代理密码"),
          kind: "password",
          placeholder: t("没有可不填"),
          showIf: "socks-proxy-enable",
        },
      ],
    },
  ],
  rdp: [
    {
      title: t("映射网络驱动器"),
      fields: [
        {
          name: "enable-drive",
          label: t("启用磁盘映射"),
          kind: "switch",
          description: t("远程桌面中会出现一个映射盘，会话里也能通过「文件」上传下载。"),
        },
        {
          name: "drive-path",
          label: t("映射空间"),
          kind: "storage",
          showIf: "enable-drive",
        },
      ],
    },
    {
      title: t("显示"),
      fields: [
        {
          name: "color-depth",
          label: t("色彩深度"),
          kind: "select",
          options: COLOR_DEPTH,
        },
        { name: "force-lossless", label: t("无损压缩"), kind: "switch" },
      ],
    },
    {
      title: t("认证"),
      fields: [{ name: "domain", label: t("域"), placeholder: t("身份验证时使用的域") }],
    },
    {
      title: t("服务器证书"),
      fields: [
        {
          name: "verify-cert",
          label: t("校验服务器证书"),
          kind: "switch",
          description: t("关闭时接受任何证书。Windows 默认使用自签名证书，打开后需填写指纹或部署受信任的证书。"),
        },
        {
          name: "cert-fingerprints",
          label: t("信任的证书指纹"),
          placeholder: "sha256:…",
          description: t("SHA-256 指纹，可直接粘贴 openssl x509 -fingerprint -sha256 的输出，多个用逗号分隔；留空时按 guacd 信任的 CA 校验。"),
          showIf: "verify-cert",
        },
        {
          name: "cert-tofu",
          label: t("首次连接时记录指纹"),
          kind: "switch",
          description: t("首次连接时记录证书指纹，之后只信任它；指纹清空后下次连接时重新记录。"),
          showIf: "verify-cert",
        },
        {
          name: "security",
          label: t("安全协议"),
          kind: "select",
          options: [
            { value: "auto", label: t("自动") },
            { value: "nla", label: "NLA" },
            { value: "tls", label: "TLS" },
            { value: "nla-ext", label: t("NLA（扩展）") },
          ],
          showIf: "verify-cert",
        },
      ],
    },
    {
      title: "RemoteApp",
      fields: [
        {
          name: "remote-app",
          label: t("程序"),
          placeholder: t("如 ||notepad"),
          description: t("只启动指定程序而不是整个桌面。"),
        },
        { name: "remote-app-dir", label: t("工作目录") },
        { name: "remote-app-args", label: t("参数") },
      ],
    },
    {
      title: t("预连接（Hyper-V 等）"),
      fields: [
        {
          name: "preconnection-id",
          label: t("预连接 ID"),
          kind: "number",
          placeholder: t("RDP 源的数字 ID"),
        },
        {
          name: "preconnection-blob",
          label: t("预连接字符"),
          placeholder: t("标识 RDP 源的任意字符串"),
        },
      ],
    },
  ],
  vnc: [
    {
      title: t("显示"),
      fields: [
        {
          name: "color-depth",
          label: t("色彩深度"),
          kind: "select",
          options: COLOR_DEPTH,
        },
        {
          name: "cursor",
          label: t("光标"),
          kind: "select",
          options: [
            { value: "local", label: t("本地") },
            { value: "remote", label: t("远程") },
          ],
        },
      ],
    },
    {
      title: t("VNC 中继"),
      fields: [
        {
          name: "dest-host",
          label: t("目标主机"),
          description: t("连接 VNC 代理（如 UltraVNC Repeater）时请求的目标主机。"),
        },
        { name: "dest-port", label: t("目标端口"), kind: "number" },
      ],
    },
  ],
  telnet: [
    {
      title: t("自动登录"),
      fields: [
        { name: "username-regex", label: t("用户名提示正则") },
        { name: "password-regex", label: t("密码提示正则") },
        { name: "login-success-regex", label: t("登录成功正则") },
        { name: "login-failure-regex", label: t("登录失败正则") },
      ],
    },
    TERMINAL_DISPLAY,
  ],
  kubernetes: [
    {
      title: t("证书"),
      fields: [
        { name: "use-ssl", label: t("使用 SSL"), kind: "switch" },
        { name: "ignore-cert", label: t("忽略证书校验"), kind: "switch" },
        { name: "ca-cert", label: t("CA 证书"), multiline: true, placeholder: "-----BEGIN CERTIFICATE-----" },
        { name: "client-cert", label: t("客户端证书"), multiline: true, placeholder: "-----BEGIN CERTIFICATE-----" },
        { name: "client-key", label: t("客户端私钥"), kind: "password", multiline: true },
      ],
    },
    TERMINAL_DISPLAY,
  ],
}

function fieldsOf(protocol: Protocol) {
  return [...(MAIN_ATTRS[protocol]?.fields ?? []), ...ADVANCED_ATTRS[protocol].flatMap((s) => s.fields)]
}

/** 所有协议用到的属性名 */
export const ALL_ATTR_NAMES = [
  ...new Set((Object.keys(ADVANCED_ATTRS) as Protocol[]).flatMap((p) => fieldsOf(p).map((f) => f.name))),
]

/** 只取当前协议的属性提交；ssh-mode 沿用原值（旧前端固定为 native） */
export function attrsForSubmit(protocol: Protocol, attrs: Attrs): Attrs {
  const out: Attrs = {}
  for (const f of fieldsOf(protocol)) {
    if (f.showIf && attrs[f.showIf] !== "true") continue
    const v = (attrs[f.name] ?? "").trim()
    if (v) out[f.name] = v
  }
  if (protocol === "ssh") out["ssh-mode"] = attrs["ssh-mode"] || "native"
  return out
}

export function validateAttrs(protocol: Protocol, attrs: Attrs): Record<string, string> {
  const errors: Record<string, string> = {}
  for (const f of fieldsOf(protocol)) {
    if (f.showIf && attrs[f.showIf] !== "true") continue
    const v = (attrs[f.name] ?? "").trim()
    if (f.required && !v) errors[f.name] = t("请输入{label}", { label: f.label })
    else if (f.kind === "number" && v && !/^\d+$/.test(v)) errors[f.name] = t("{label}必须是数字", { label: f.label })
  }
  return errors
}

type FieldsProps = {
  section: Section
  attrs: Attrs
  errors: Record<string, string>
  /** 已设置的密钥类属性（接口不回显），用于提示“留空不修改” */
  secretSet: Record<string, boolean>
  onChange: (name: string, value: string) => void
}

export function AttrSection({ section, attrs, errors, secretSet, onChange, legend = true }: FieldsProps & { legend?: boolean }) {
  const storages = useQuery({
    queryKey: ["storages", "shares"],
    queryFn: () => api.get<{ id: string; name: string }[]>("/storages/shares"),
    enabled: section.fields.some((f) => f.kind === "storage"),
  })
  const fields = section.fields.filter((f) => !f.showIf || attrs[f.showIf] === "true")

  const body = (
    <FieldGroup className="gap-4">
      {fields.map((f) => {
        const id = `attr-${f.name}`
        const value = attrs[f.name] ?? ""
        const error = errors[f.name]
        if (f.kind === "switch") {
          return (
            <Field key={f.name} orientation="horizontal">
              <FieldContent>
                <FieldLabel htmlFor={id}>{f.label}</FieldLabel>
                {f.description && <FieldDescription>{f.description}</FieldDescription>}
              </FieldContent>
              <Switch id={id} checked={value === "true"} onCheckedChange={(c) => onChange(f.name, c ? "true" : "")} />
            </Field>
          )
        }
        const selectOptions =
          f.kind === "storage"
            ? [
                { value: DEFAULT, label: t("操作人的默认空间") },
                ...(storages.data ?? []).map((s) => ({
                  value: s.id,
                  label: s.name,
                })),
              ]
            : f.kind === "select"
              ? [{ value: DEFAULT, label: t("默认") }, ...(f.options ?? [])]
              : null
        return (
          <Field key={f.name} data-invalid={!!error}>
            <FieldLabel htmlFor={id}>{f.label}</FieldLabel>
            {selectOptions ? (
              <Select value={value || DEFAULT} onValueChange={(v) => onChange(f.name, v === DEFAULT ? "" : v)}>
                <SelectTrigger id={id} className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {selectOptions.map((o) => (
                    <SelectItem key={o.value} value={o.value}>
                      {o.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            ) : f.multiline ? (
              // PEM 证书是多行文本，单行输入框会丢掉换行
              <Textarea
                id={id}
                rows={4}
                className="font-mono text-xs"
                spellCheck={false}
                placeholder={f.kind === "password" && secretSet[f.name] ? t("已设置，留空表示不修改") : f.placeholder}
                value={value}
                onChange={(e) => onChange(f.name, e.target.value)}
                aria-invalid={!!error}
              />
            ) : (
              <Input
                id={id}
                type={f.kind === "password" ? "password" : "text"}
                inputMode={f.kind === "number" ? "numeric" : undefined}
                autoComplete={f.kind === "password" ? "new-password" : "off"}
                placeholder={f.kind === "password" && secretSet[f.name] ? t("已设置，留空表示不修改") : f.placeholder}
                value={value}
                onChange={(e) => onChange(f.name, e.target.value)}
                aria-invalid={!!error}
              />
            )}
            {f.kind === "storage" && <FieldDescription>{t("为空时使用发起会话的用户自己的空间。")}</FieldDescription>}
            {f.kind !== "storage" && f.description && <FieldDescription>{f.description}</FieldDescription>}
            {error && <FieldError>{error}</FieldError>}
          </Field>
        )
      })}
    </FieldGroup>
  )

  if (!legend) return body
  return (
    <FieldSet className="gap-3">
      <FieldLegend variant="label">{section.title}</FieldLegend>
      {body}
    </FieldSet>
  )
}
