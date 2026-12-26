// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

// Smoke check against a running instance: console loads, admin can sign in, core list APIs answer.
// No dependencies (Node 18+).
//
//   SMOKE_URL=http://127.0.0.1:8088 SMOKE_PASSWORD=... node scripts/smoke.mjs
//   SMOKE_USER defaults to admin. The account must not have TOTP enabled.
const base = (process.env.SMOKE_URL || "").replace(/\/$/, "")
const user = process.env.SMOKE_USER || "admin"
const password = process.env.SMOKE_PASSWORD
if (!base || !password) {
  console.error("set SMOKE_URL and SMOKE_PASSWORD")
  process.exit(2)
}

let failed = 0
let token = ""
const check = (name, ok, detail = "") => {
  console.log(`${ok ? "PASS" : "FAIL"} ${name}${!ok && detail ? " :: " + String(detail).slice(0, 200) : ""}`)
  if (!ok) failed++
}
const req = async (method, path, body, headers = {}) => {
  const r = await fetch(base + path, {
    method,
    headers: { "Content-Type": "application/json", ...(token && { "X-Auth-Token": token }), ...headers },
    body: body && JSON.stringify(body),
    signal: AbortSignal.timeout(15000),
  })
  const text = await r.text()
  let json = {}
  try { json = JSON.parse(text) } catch {}
  return { status: r.status, text, json }
}

try {
  const health = await req("GET", "/healthz")
  check("GET /healthz", health.status === 200, health.status)

  const home = await req("GET", "/", undefined, { Accept: "text/html" })
  check("console HTML", home.status === 200 && /<div id="root"/.test(home.text), home.status)

  const login = await req("POST", "/api/login", { username: user, password })
  token = login.json.data?.token || ""
  check("sign in", login.json.code === 1 && token !== "", login.text)

  const info = await req("GET", "/api/account/info")
  check("GET /api/account/info", info.json.code === 1, info.text)
  if (info.json.data?.needChangePassword) {
    check("password usable", false, `${user} must change the password before the APIs answer; change it in the console and rerun`)
    throw null
  }

  for (const path of ["/api/assets/paging", "/api/users/paging", "/api/sessions/paging", "/api/strategies/paging"]) {
    const r = await req("GET", `${path}?pageIndex=1&pageSize=10`)
    check(`GET ${path}`, r.json.code === 1 && Array.isArray(r.json.data?.items), r.text)
  }

  const counter = await req("GET", "/api/overview/counter")
  check("GET /api/overview/counter", counter.json.code === 1, counter.text)
} catch (e) {
  if (e) check("reach " + base, false, e.message)
}

console.log(failed ? `\nsmoke: ${failed} failed` : "\nsmoke: ok")
process.exit(failed ? 1 : 0)
