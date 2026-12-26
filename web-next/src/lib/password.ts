// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

const CHARSET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789!@#$%^&*"

/** 浏览器端生成随机密码（crypto.getRandomValues，拒绝采样避免取模偏差） */
export function generatePassword(length = 16) {
  const out: string[] = []
  const limit = 256 - (256 % CHARSET.length)
  const buf = new Uint8Array(length * 2)
  while (out.length < length) {
    crypto.getRandomValues(buf)
    for (const b of buf) {
      if (b < limit) out.push(CHARSET[b % CHARSET.length])
      if (out.length === length) break
    }
  }
  return out.join("")
}
