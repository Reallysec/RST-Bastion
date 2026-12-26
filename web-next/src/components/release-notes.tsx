// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { TriangleAlertIcon } from "lucide-react"
import { Fragment } from "react"

import { Alert, AlertDescription, AlertTitle } from "@/components/reui/alert"
import { lang, t } from "@/lib/i18n"

/** 一个版本的更新说明，与后端 release.Note 一致 */
export type ReleaseNote = { version: string; notes_zh: string; notes_en: string }

type Section = { title: string; lines: string[] }

/** 「升级前请注意」小节的固定标题（见 server/release/notes/README.md） */
const WARNING = ["升级前请注意", "Before you upgrade"]

function sectionsOf(n: ReleaseNote): Section[] {
  const text = (lang === "en" ? n.notes_en || n.notes_zh : n.notes_zh || n.notes_en) ?? ""
  const out: Section[] = []
  for (const raw of text.split("\n")) {
    const line = raw.trim()
    if (line.startsWith("## ")) out.push({ title: line.slice(3).trim(), lines: [] })
    else if (line) {
      if (!out.length) out.push({ title: "", lines: [] })
      out[out.length - 1].lines.push(line)
    }
  }
  return out
}

/** 只认「- 」列表和段落，其余原样显示为文本，不解析 HTML 和链接 */
function Lines({ lines }: { lines: string[] }) {
  const blocks: { list: boolean; lines: string[] }[] = []
  for (const line of lines) {
    const list = line.startsWith("- ")
    const last = blocks.at(-1)
    if (list && last?.list) last.lines.push(line.slice(2))
    else blocks.push({ list, lines: [list ? line.slice(2) : line] })
  }
  return blocks.map((b, i) =>
    b.list ? (
      <ul key={i} className="flex list-disc flex-col gap-1 ps-5">
        {b.lines.map((l, j) => (
          <li key={j}>{l}</li>
        ))}
      </ul>
    ) : (
      <p key={i}>{b.lines[0]}</p>
    ),
  )
}

/** 各版本的「升级前请注意」，合并显示；没有时不占位置 */
export function UpgradeWarnings({ notes }: { notes: ReleaseNote[] }) {
  const items = notes
    .map((n) => ({ version: n.version, lines: sectionsOf(n).filter((s) => WARNING.includes(s.title)).flatMap((s) => s.lines) }))
    .filter((n) => n.lines.length)
  if (!items.length) return null
  return (
    <Alert variant="warning" role="note">
      <TriangleAlertIcon aria-hidden="true" />
      <AlertTitle>{t("升级前请注意")}</AlertTitle>
      <AlertDescription className="flex flex-col gap-1 text-start">
        {items.map((n) => (
          <Fragment key={n.version}>
            {items.length > 1 && <p className="font-medium tabular-nums">{n.version}</p>}
            <Lines lines={n.lines} />
          </Fragment>
        ))}
      </AlertDescription>
    </Alert>
  )
}

/** 更新说明，新的在前，「升级前请注意」合并在最上面 */
export function ReleaseNotes({ notes, showVersion = true }: { notes?: ReleaseNote[]; showVersion?: boolean }) {
  if (!notes?.length) return <p className="text-sm text-muted-foreground">{t("没有取到更新说明")}</p>
  return (
    <div className="flex flex-col gap-4 text-sm">
      <UpgradeWarnings notes={notes} />
      {notes.map((n) => (
        <section key={n.version} aria-label={n.version} className="flex flex-col gap-2">
          {showVersion && <p className="font-medium tabular-nums">{n.version}</p>}
          {sectionsOf(n)
            .filter((s) => !WARNING.includes(s.title))
            .map((s, i) => (
              <div key={i} className="flex flex-col gap-1">
                {s.title && <p className="text-muted-foreground">{s.title}</p>}
                <Lines lines={s.lines} />
              </div>
            ))}
        </section>
      ))}
    </div>
  )
}
