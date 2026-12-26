// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

// 界面语言：中文原文就是翻译的键，英文词典放在 src/locales/en/*.ts，企业版的放在 src/ee/locales/en/*.ts（每个文件导出 default: Record<中文, English>）。
// 切换语言后整页刷新，所以模块顶层的常量（表单校验文案、选项标签等）也可以直接调用 t()。
export type Lang = "zh" | "en"

const STORAGE_KEY = "lang"

function detect(): Lang {
  try {
    const v = localStorage.getItem(STORAGE_KEY)
    if (v === "zh" || v === "en") return v
  } catch {
    /* 隐私模式下忽略 */
  }
  return typeof navigator !== "undefined" && !navigator.language.toLowerCase().startsWith("zh") ? "en" : "zh"
}

export const lang: Lang = detect()

const en: Record<string, string> = {}
if (lang === "en") {
  const modules = import.meta.glob<{ default: Record<string, string> }>(["../locales/en/*.ts", "../ee/locales/en/*.ts"], { eager: true })
  for (const m of Object.values(modules)) Object.assign(en, m.default)
}

if (typeof document !== "undefined") document.documentElement.lang = lang === "en" ? "en" : "zh-CN"

/** BCP 47 区域标识，给 toLocaleString / Intl 用 */
export const locale = lang === "en" ? "en-US" : "zh-CN"

/**
 * 翻译：t("共 {count} 条", { count: 3 })。英文词典没有这一条时显示中文原文。
 * 占位符写成 {name}，中英文两边保持同名。
 */
export function t(zh: string, vars?: Record<string, string | number>): string {
  // 同一个中文在不同语境下英文不同时，键写成「授权@@license」：中文界面只显示 @@ 前面的部分
  const at = zh.indexOf("@@")
  const plain = at >= 0 ? zh.slice(0, at) : zh
  const s = lang === "en" ? (en[zh] ?? plain) : plain
  if (!vars) return s
  return s.replace(/\{(\w+)\}/g, (m, k: string) => (k in vars ? String(vars[k]) : m))
}

const CJK = /[一-龥]/

// 词典里带 {占位符} 的键编成正则，用来匹配后端拼好变量的整句（如「目标版本 {to} 不比当前版本 {from} 新…」）
let templates: { re: RegExp; names: string[]; en: string; fixed: number }[] | undefined
function getTemplates() {
  templates ??= Object.entries(en)
    // 固定文字里少于两个汉字的（「{r}秒」「「{name}」」）太宽泛，会误套在别的提示上，不参与匹配
    .filter(([k]) => /\{\w+\}/.test(k) && !k.includes("@@") && (k.replace(/\{\w+\}/g, "").match(/[一-龥]/g)?.length ?? 0) >= 2)
    .map(([k, v]) => {
      const names: string[] = []
      const src = k
        .split(/(\{\w+\})/)
        .map((p) => {
          const m = /^\{(\w+)\}$/.exec(p)
          if (!m) return p.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")
          names.push(m[1])
          return "(.+?)"
        })
        .join("")
      return { re: new RegExp(`^${src}$`), names, en: v, fixed: k.replace(/\{\w+\}/g, "").length }
    })
    // 固定文字越多越具体，先匹配（「任务 {id}，备份…」要排在「任务 {id}」前面）
    .sort((a, b) => b.fixed - a.fixed)
  return templates
}

// 整句翻译：精确匹配，或按带占位符的词条匹配；变量里还有中文时再翻一次，「、」分隔的列表改成英文逗号
function whole(msg: string): string | undefined {
  if (en[msg]) return en[msg]
  for (const tpl of getTemplates()) {
    const m = tpl.re.exec(msg)
    if (!m) continue
    return tpl.names.reduce((s, name, i) => {
      const v = m[i + 1].replaceAll("、", ", ")
      return s.replaceAll(`{${name}}`, CJK.test(v) ? translateMessage(v) : v)
    }, tpl.en)
  }
  return undefined
}

function one(msg: string): string {
  const hit = whole(msg)
  if (hit) return hit
  // 「固定部分：详情」或 Go 的「固定部分: 错误」：翻译冒号前面；详情里若还有中文（如嵌套的错误）再翻一次
  for (const sep of ["：", ": "]) {
    for (let i = msg.indexOf(sep); i > 0; i = msg.indexOf(sep, i + 1)) {
      const head = msg.slice(0, i)
      const h = whole(head) ?? en[`${head}：`]
      if (h) return `${h.replace(/[:：]\s*$/, "")}: ${translateMessage(msg.slice(i + sep.length))}`
    }
  }
  return msg
}

/**
 * 翻译后端返回的提示。依次尝试：整句精确匹配；按带 {占位符} 的词条匹配（「密码至少 {n} 位」这类）；
 * 「固定部分：详情」只翻译冒号前面；用「；」连起来的几句分别翻译。都匹配不到时显示原文。
 */
export function translateMessage(msg: string): string {
  if (lang !== "en" || !msg || !CJK.test(msg)) return msg
  const hit = whole(msg)
  if (hit) return hit
  return msg.split("；").map(one).join("; ")
}

export function setLang(next: Lang) {
  if (next === lang) return
  try {
    localStorage.setItem(STORAGE_KEY, next)
  } catch {
    /* 隐私模式下忽略 */
  }
  window.location.reload()
}
