// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { useEffect } from "react"
import { Controller, useForm, useWatch } from "react-hook-form"
import { zodResolver } from "@hookform/resolvers/zod"
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query"
import { z } from "zod"
import { toast } from "sonner"

import { Alert, AlertAction, AlertDescription } from "@/components/reui/alert"
import { Button } from "@/components/ui/button"
import { Field, FieldDescription, FieldError, FieldGroup, FieldLabel, FieldSeparator } from "@/components/ui/field"
import { Input } from "@/components/ui/input"
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"
import { Sheet, SheetContent, SheetDescription, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet"
import { Skeleton } from "@/components/ui/skeleton"
import { Spinner } from "@/components/ui/spinner"
import { Textarea } from "@/components/ui/textarea"
import { t } from "@/lib/i18n"
import { assetApi, blank, isDatabase, nodeApi, PROTOCOLS, type AssetInput } from "./asset-api"
import { MultiSelect } from "@/components/multi-select"
import {
  ADVANCED_ATTRS,
  ALL_ATTR_NAMES,
  AttrSection,
  attrsForSubmit,
  MAIN_ATTRS,
  validateAttrs,
  type Attrs,
} from "./asset-attributes"

const NONE = "__none__"

const schema = z
  .object({
    name: z.string().trim().min(1, t("请输入资产名称")).max(200),
    protocol: z.enum(["ssh", "rdp", "vnc", "telnet", "kubernetes", "mysql", "postgresql", "redis"]),
    ip: z.string().trim().min(1, t("请输入主机地址")).max(200),
    port: z.coerce.number().int().min(1, t("端口范围 1-65535")).max(65535, t("端口范围 1-65535")),
    accountType: z.enum(["custom", "credential", "private-key"]),
    username: z.string().max(200).optional(),
    password: z.string().max(500).optional(),
    privateKey: z.string().optional(),
    passphrase: z.string().max(500).optional(),
    credentialId: z.string().optional(),
    accessGatewayId: z.string().optional(),
    tags: z.string().max(500).optional(),
    nodeIds: z.array(z.string()),
    description: z.string().max(1000).optional(),
    attrs: z.record(z.string(), z.string()),
  })
  .superRefine((v, ctx) => {
    for (const [name, message] of Object.entries(validateAttrs(v.protocol, v.attrs))) {
      ctx.addIssue({ code: "custom", path: ["attrs", name], message })
    }
    if (v.accountType === "credential" && (!v.credentialId || v.credentialId === NONE)) {
      ctx.addIssue({
        code: "custom",
        path: ["credentialId"],
        message: t("请选择授权凭证"),
      })
    }
  })

type FormValues = z.input<typeof schema>

// 按钮的 disabled 要等下一次渲染才生效，连点会在那之前发出两次创建请求。
// 锁放在组件外：渲染期间改模块变量会被静态检查判为副作用，而 ref 在提交回调里同样会被判为渲染期读取。
// 释放放在 useMutation 的 onSettled：传给 mutate() 的回调在组件卸载后不会触发，锁会一直不放。
let assetFormSubmitting = false

function beginAssetSave(pending: boolean, run: () => void) {
  if (assetFormSubmitting || pending) return
  assetFormSubmitting = true
  run()
}

function releaseAssetSave() {
  assetFormSubmitting = false
}

const EMPTY: FormValues = {
  name: "",
  protocol: "ssh",
  ip: "",
  port: 22,
  accountType: "custom",
  username: "",
  password: "",
  privateKey: "",
  passphrase: "",
  credentialId: NONE,
  accessGatewayId: NONE,
  tags: "",
  description: "",
  nodeIds: [],
  attrs: {},
}

type Props = {
  open: boolean
  onOpenChange: (open: boolean) => void
  /** 为空表示新建；copy 为 true 时以该资产为模板新建 */
  assetId?: string | null
  copy?: boolean
}

export function AssetFormSheet({ open, onOpenChange, assetId, copy = false }: Props) {
  const queryClient = useQueryClient()
  const editing = Boolean(assetId) && !copy
  const loadsDetail = Boolean(assetId)

  const detail = useQuery({
    queryKey: ["asset", assetId],
    queryFn: () => assetApi.get(assetId as string),
    enabled: open && loadsDetail,
  })
  const credentials = useQuery({
    queryKey: ["credentials", "all"],
    queryFn: assetApi.credentials,
    enabled: open,
  })
  const gateways = useQuery({
    queryKey: ["access-gateways", "all"],
    queryFn: assetApi.gateways,
    enabled: open,
  })
  const nodes = useQuery({ queryKey: ["asset-nodes"], queryFn: nodeApi.tree, enabled: open })

  const form = useForm<FormValues>({
    resolver: zodResolver(schema),
    defaultValues: EMPTY,
  })
  const { register, control, handleSubmit, reset, setValue, formState } = form
  const protocol = useWatch({ control, name: "protocol" })
  const accountType = useWatch({ control, name: "accountType" })
  const attrs = useWatch({ control, name: "attrs" }) as Attrs
  const setAttr = (name: string, value: string) =>
    setValue("attrs", { ...form.getValues("attrs"), [name]: value }, { shouldDirty: true })

  useEffect(() => {
    if (!open) return
    if (!loadsDetail) {
      reset(EMPTY)
      return
    }
    const d = detail.data
    // 切换资产时忽略上一条详情，避免把 A 的字段提交到 B
    if (!d || d.id !== assetId) return
    reset({
      name: copy ? t("{name} 副本", { name: d.name }) : d.name,
      protocol: d.protocol,
      ip: d.ip,
      port: d.port,
      accountType: d.accountType || "custom",
      username: blank(d.username),
      password: "",
      privateKey: "",
      passphrase: "",
      credentialId: blank(d.credentialId) || NONE,
      accessGatewayId: blank(d.accessGatewayId) || NONE,
      tags: blank(d.tags),
      nodeIds: Array.isArray(d.nodeIds) ? (d.nodeIds as string[]) : [],
      description: blank(d.description),
      attrs: Object.fromEntries(
        [...ALL_ATTR_NAMES, "ssh-mode"].map((n) => [n, typeof d[n] === "string" ? (d[n] as string) : ""]),
      ),
    })
  }, [open, loadsDetail, copy, detail.data, assetId, reset])

  const save = useMutation({
    mutationFn: ({ attrs: attrInput, ...values }: z.output<typeof schema>) => {
      const input: AssetInput = {
        ...values,
        credentialId: values.credentialId === NONE ? "" : values.credentialId,
        accessGatewayId: values.accessGatewayId === NONE ? "" : values.accessGatewayId,
        // 协议属性与资产字段平铺提交，后端按协议挑出属性保存
        ...attrsForSubmit(values.protocol, attrInput),
      }
      if (values.protocol === "kubernetes") Object.assign(input, { username: "", password: "", credentialId: "" })
      // 后端在没有提交证书指纹时沿用已记录的值；管理员清空了原有的指纹时显式提交空字符串，表示重置
      if (editing && detail.data?.["cert-fingerprints"] && !input["cert-fingerprints"] && attrInput["verify-cert"] === "true") {
        Object.assign(input, { "cert-fingerprints": "" })
      }
      return editing ? assetApi.update(assetId as string, input) : assetApi.create(input)
    },
    onSuccess: () => {
      toast.success(editing ? t("资产已更新") : t("资产已创建"))
      void queryClient.invalidateQueries({ queryKey: ["assets"] })
      void queryClient.invalidateQueries({ queryKey: ["asset", assetId] })
      void queryClient.invalidateQueries({ queryKey: ["license"] })
      void queryClient.invalidateQueries({ queryKey: ["asset-nodes"] })
      onOpenChange(false)
    },
    onError: (e) => toast.error(e instanceof Error ? e.message : t("保存失败")),
    onSettled: releaseAssetSave,
  })

  const loading = loadsDetail && detail.isLoading
  const detailReady = !loadsDetail || detail.data?.id === assetId
  // 只在还没拿到资产时才算加载失败；后台刷新失败时 data 仍在，继续编辑
  const detailFailed = detail.isError && !detailReady
  const secretHint = (set?: boolean) => (editing && set ? t("已设置，留空表示不修改") : undefined)
  const attrErrors = Object.fromEntries(
    Object.entries(formState.errors.attrs ?? {}).map(([k, v]) => [k, (v as { message?: string } | undefined)?.message ?? ""]),
  )
  // 密钥类属性接口不回显，返回 xxxSet 标记；复制时不沿用
  const secretSet: Record<string, boolean> = editing
    ? {
        "socks-proxy-password": detail.data?.["socks-proxy-passwordSet"] === true,
        "client-key": detail.data?.["client-keySet"] === true,
      }
    : {}

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent className="w-full gap-0 sm:max-w-lg">
        <SheetHeader>
          <SheetTitle>{editing ? t("编辑资产") : copy ? t("复制资产") : t("新建资产")}</SheetTitle>
          <SheetDescription>
            {copy ? t("密码、私钥不会被复制，使用自定义账号时请重新填写。") : t("账号信息加密保存，不会回显到页面。")}
          </SheetDescription>
        </SheetHeader>

        {detailFailed ? (
          <div className="p-4">
            <Alert variant="destructive">
              <AlertDescription>
                {t("加载失败：{message}。保存已停用，避免覆盖原有资产。", {
                  message: detail.error instanceof Error ? detail.error.message : t("请重试"),
                })}
              </AlertDescription>
              <AlertAction>
                <Button size="sm" variant="outline" onClick={() => void detail.refetch()}>
                  {t("重试")}
                </Button>
              </AlertAction>
            </Alert>
          </div>
        ) : loading || !detailReady ? (
          <div className="flex flex-col gap-4 p-4" aria-busy="true">
            {Array.from({ length: 6 }, (_, i) => (
              <Skeleton key={i} className="h-9 w-full" />
            ))}
          </div>
        ) : (
          <form
            id="asset-form"
            className="min-h-0 flex-1 overflow-y-auto px-4 pb-4"
            onSubmit={handleSubmit((v) => {
              beginAssetSave(save.isPending, () => {
                save.mutate(v as z.output<typeof schema>)
              })
            })}
          >
            <FieldGroup className="gap-4">
              <Field data-invalid={!!formState.errors.name}>
                <FieldLabel htmlFor="asset-name">{t("名称")}</FieldLabel>
                <Input id="asset-name" {...register("name")} aria-invalid={!!formState.errors.name} />
                <FieldError errors={[formState.errors.name]} />
              </Field>

              <div className="grid grid-cols-1 gap-4 sm:grid-cols-[1fr_2fr_1fr]">
                <Field>
                  <FieldLabel>{t("协议")}</FieldLabel>
                  <Controller
                    control={control}
                    name="protocol"
                    render={({ field }) => (
                      <Select
                        value={field.value}
                        onValueChange={(v) => {
                          field.onChange(v)
                          const p = PROTOCOLS.find((x) => x.value === v)
                          if (p) setValue("port", p.port)
                          // Kubernetes 不使用账号；只有 SSH 支持密钥
                          if (v === "kubernetes" || (v !== "ssh" && accountType === "private-key"))
                            setValue("accountType", "custom")
                        }}
                      >
                        <SelectTrigger aria-label={t("协议")} className="w-full">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent>
                          {PROTOCOLS.map((p) => (
                            <SelectItem key={p.value} value={p.value}>
                              {p.label}
                            </SelectItem>
                          ))}
                        </SelectContent>
                      </Select>
                    )}
                  />
                </Field>
                <Field data-invalid={!!formState.errors.ip}>
                  <FieldLabel htmlFor="asset-ip">{t("主机地址")}</FieldLabel>
                  <Input id="asset-ip" placeholder={t("IP 或域名")} {...register("ip")} aria-invalid={!!formState.errors.ip} />
                  <FieldError errors={[formState.errors.ip]} />
                </Field>
                <Field data-invalid={!!formState.errors.port}>
                  <FieldLabel htmlFor="asset-port">{t("端口")}</FieldLabel>
                  <Input id="asset-port" inputMode="numeric" {...register("port")} aria-invalid={!!formState.errors.port} />
                  <FieldError errors={[formState.errors.port]} />
                </Field>
              </div>

              {MAIN_ATTRS[protocol] && (
                <AttrSection
                  section={MAIN_ATTRS[protocol]}
                  legend={false}
                  attrs={attrs}
                  errors={attrErrors}
                  secretSet={secretSet}
                  onChange={setAttr}
                />
              )}

              {protocol !== "kubernetes" && (
                <>
                  <Field>
                    <FieldLabel>{t("账户类型")}</FieldLabel>
                    <Controller
                      control={control}
                      name="accountType"
                      render={({ field }) => (
                        <RadioGroup value={field.value} onValueChange={field.onChange} className="flex flex-wrap gap-4">
                          {[
                            { value: "custom", label: t("密码") },
                            { value: "credential", label: t("授权凭证") },
                            ...(protocol === "ssh" ? [{ value: "private-key", label: t("密钥") }] : []),
                          ].map((o) => (
                            <Field key={o.value} orientation="horizontal" className="w-auto gap-2">
                              <RadioGroupItem value={o.value} id={`account-${o.value}`} />
                              <FieldLabel htmlFor={`account-${o.value}`} className="font-normal">
                                {o.label}
                              </FieldLabel>
                            </Field>
                          ))}
                        </RadioGroup>
                      )}
                    />
                  </Field>

                  {accountType === "credential" ? (
                    <Field data-invalid={!!formState.errors.credentialId}>
                      <FieldLabel>{t("授权凭证")}</FieldLabel>
                      <Controller
                        control={control}
                        name="credentialId"
                        render={({ field }) => (
                          <Select value={field.value} onValueChange={field.onChange}>
                            <SelectTrigger aria-label={t("授权凭证")} className="w-full">
                              <SelectValue placeholder={t("选择授权凭证")} />
                            </SelectTrigger>
                            <SelectContent>
                              <SelectItem value={NONE}>{t("请选择")}</SelectItem>
                              {(credentials.data ?? []).map((c) => (
                                <SelectItem key={c.id} value={c.id}>
                                  {c.name}
                                </SelectItem>
                              ))}
                            </SelectContent>
                          </Select>
                        )}
                      />
                      <FieldError errors={[formState.errors.credentialId]} />
                    </Field>
                  ) : (
                    <>
                      <Field>
                        <FieldLabel htmlFor="asset-username">{t("用户名")}</FieldLabel>
                        <Input id="asset-username" autoComplete="off" {...register("username")} />
                      </Field>
                      {accountType === "custom" ? (
                        <Field>
                          <FieldLabel htmlFor="asset-password">{t("密码")}</FieldLabel>
                          <Input
                            id="asset-password"
                            type="password"
                            autoComplete="new-password"
                            placeholder={secretHint(detail.data?.passwordSet)}
                            {...register("password")}
                          />
                        </Field>
                      ) : (
                        <>
                          <Field>
                            <FieldLabel htmlFor="asset-key">{t("私钥")}</FieldLabel>
                            <Textarea
                              id="asset-key"
                              rows={5}
                              className="font-mono text-xs"
                              placeholder={secretHint(detail.data?.privateKeySet) ?? "-----BEGIN OPENSSH PRIVATE KEY-----"}
                              {...register("privateKey")}
                            />
                          </Field>
                          <Field>
                            <FieldLabel htmlFor="asset-passphrase">{t("私钥口令")}</FieldLabel>
                            <Input
                              id="asset-passphrase"
                              type="password"
                              autoComplete="new-password"
                              placeholder={secretHint(detail.data?.passphraseSet)}
                              {...register("passphrase")}
                            />
                          </Field>
                        </>
                      )}
                    </>
                  )}
                </>
              )}

              <Field>
                <FieldLabel>{t("接入网关")}</FieldLabel>
                <Controller
                  control={control}
                  name="accessGatewayId"
                  render={({ field }) => (
                    <Select value={field.value} onValueChange={field.onChange}>
                      <SelectTrigger aria-label={t("接入网关")} className="w-full">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value={NONE}>{t("直连（不使用网关）")}</SelectItem>
                        {(gateways.data ?? []).map((g) => (
                          <SelectItem key={g.id} value={g.id}>
                            {g.name}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  )}
                />
                <FieldDescription>{t("目标资产不能被直接访问时，经由 SSH 跳板机转发。")}</FieldDescription>
              </Field>

              <Field>
                <FieldLabel htmlFor="asset-nodes">{t("所属节点")}</FieldLabel>
                <Controller
                  control={control}
                  name="nodeIds"
                  render={({ field }) => (
                    <MultiSelect
                      id="asset-nodes"
                      options={(nodes.data ?? []).map((n) => ({ value: n.id, label: n.path }))}
                      value={field.value}
                      onChange={field.onChange}
                      loading={nodes.isLoading}
                      placeholder={t("不属于任何节点")}
                      emptyText={t("还没有节点，可在资产列表左侧新建")}
                    />
                  )}
                />
                <FieldDescription>{t("可以属于多个节点。按节点授权时，节点下的资产自动包含在内。")}</FieldDescription>
              </Field>

              <Field>
                <FieldLabel htmlFor="asset-tags">{t("标签")}</FieldLabel>
                <Input id="asset-tags" placeholder={t("多个标签用英文逗号分隔")} {...register("tags")} />
              </Field>
              <Field>
                <FieldLabel htmlFor="asset-desc">{t("备注")}</FieldLabel>
                <Textarea id="asset-desc" rows={3} {...register("description")} />
              </Field>

              {ADVANCED_ATTRS[protocol].map((section) => (
                <div key={section.title} className="flex flex-col gap-4">
                  <FieldSeparator />
                  <AttrSection section={section} attrs={attrs} errors={attrErrors} secretSet={secretSet} onChange={setAttr} />
                </div>
              ))}
            </FieldGroup>
          </form>
        )}

        <SheetFooter className="flex-row justify-end border-t">
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            {t("取消")}
          </Button>
          <Button type="submit" form="asset-form" disabled={save.isPending || !detailReady}>
            {save.isPending && <Spinner />}
            {t("保存")}
          </Button>
        </SheetFooter>
      </SheetContent>
    </Sheet>
  )
}
