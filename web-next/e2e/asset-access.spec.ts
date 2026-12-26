// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import { expect, test, type Page } from "@playwright/test"
import { mkdir } from "node:fs/promises"
import { fileURLToPath } from "node:url"

// 截图放在已被 git 忽略的 test-results/ 下
const shot = fileURLToPath(new URL("../test-results/screenshots", import.meta.url))

async function login(page: Page) {
  await page.goto("/login")
  await page.getByRole("textbox", { name: "用户名" }).fill("admin")
  await page.getByRole("textbox", { name: "密码" }).fill("audit-pass-1")
  await page.getByRole("button", { name: "登录" }).click()
  await expect(page).not.toHaveURL(/\/login|change-password/)
}

test.beforeAll(async () => {
  await mkdir(shot, { recursive: true })
})

test("创建资产、按地址找到它，连接失败会留下原因且不算接入", async ({ page }) => {
  await page.setViewportSize({ width: 1280, height: 800 })
  await login(page)
  await page.goto("/assets")
  await expect(page.getByRole("heading", { name: "资产管理" })).toBeVisible()
  await expect(page.getByText("主机、数据库与远程桌面资产")).toHaveCount(0)
  await page.screenshot({ path: `${shot}/assets-list.png` })

  await page.getByRole("button", { name: "新建资产" }).click()
  const dialog = page.getByRole("dialog", { name: "新建资产" })
  await dialog.getByLabel("名称").fill("e2e-closed-f4a7")
  await dialog.getByLabel("主机地址").fill("127.0.0.1")
  await dialog.getByLabel("端口").fill("1")
  await dialog.getByLabel("端口").press("Enter")
  await expect(page.getByText("资产已创建")).toBeVisible()

  const search = page.getByRole("textbox", { name: "搜索名称或地址" })
  await search.fill("127.0.0.1")
  const row = page.getByRole("row").filter({ hasText: "e2e-closed-f4a7" })
  await expect(row).toBeVisible()
  await expect(row).toContainText("127.0.0.1:1")
  await expect(page).toHaveURL(/[?&]q=127\.0\.0\.1/)
  await page.reload()
  await expect(search).toHaveValue("127.0.0.1")
  await expect(page.getByRole("row").filter({ hasText: "e2e-closed-f4a7" })).toBeVisible()

  await page.getByRole("button", { name: "e2e-closed-f4a7 的更多操作" }).click()
  await page.getByRole("menuitem", { name: "编辑" }).click()
  const editor = page.getByRole("dialog", { name: "编辑资产" })
  await editor.getByLabel("名称").fill("e2e-renamed-f4a7")
  await editor.getByRole("button", { name: "保存" }).click()
  await expect(page.getByText("资产已更新")).toBeVisible()
  await page.reload()
  await search.fill("127.0.0.1")
  const renamed = page.getByRole("row").filter({ hasText: "e2e-renamed-f4a7" })
  await expect(renamed).toBeVisible()
  await expect(renamed).not.toHaveText(/\d{4}-\d{2}-\d{2}/)

  const popupPromise = page.waitForEvent("popup")
  await renamed.getByRole("button", { name: "接入" }).click()
  const popup = await popupPromise
  await expect(popup.getByRole("alert")).toContainText("创建SSH客户端失败", { timeout: 20_000 })
  await popup.screenshot({ path: `${shot}/connect-failed.png` })
  await popup.close()

  await page.goto("/assets")
  await page.getByRole("textbox", { name: "搜索名称或地址" }).fill("127.0.0.1")
  await expect(page.getByRole("row").filter({ hasText: "e2e-renamed-f4a7" })).not.toHaveText(/\d{4}-\d{2}-\d{2}/)

  await page.goto("/sessions/history")
  const failed = page.getByRole("row").filter({ hasText: "e2e-renamed-f4a7" })
  await expect(failed).toContainText("创建SSH客户端失败")
  await page.screenshot({ path: `${shot}/history-failure.png` })
})

test("连点保存只创建一个资产", async ({ page }) => {
  await login(page)
  await page.goto("/assets")
  let posts = 0
  await page.route("**/api/assets", async (route) => {
    if (route.request().method() === "POST") {
      posts += 1
      await new Promise((resolve) => setTimeout(resolve, 400))
    }
    await route.continue()
  })
  await page.getByRole("button", { name: "新建资产" }).click()
  const dialog = page.getByRole("dialog", { name: "新建资产" })
  await dialog.getByLabel("名称").fill("e2e-once-f4a7")
  await dialog.getByLabel("主机地址").fill("10.44.44.44")
  await dialog.locator("form").evaluate((form: HTMLFormElement) => {
    form.requestSubmit()
    form.requestSubmit()
  })
  await expect(page.getByText("资产已创建")).toBeVisible()
  expect(posts).toBe(1)
  await page.getByRole("textbox", { name: "搜索名称或地址" }).fill("e2e-once-f4a7")
  await expect(page.getByRole("row").filter({ hasText: "e2e-once-f4a7" })).toHaveCount(1)
})

test("详情加载失败时不能保存，空节点不会显示成还没有资产", async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await login(page)
  await page.goto("/assets")
  await expect(page.getByRole("button", { name: "新建资产" })).toBeVisible()
  await expect(page.getByRole("textbox", { name: "搜索名称或地址" })).toBeVisible()
  await page.screenshot({ path: `${shot}/assets-narrow.png` })

  await page.getByRole("button", { name: "新建资产" }).click()
  const dialog = page.getByRole("dialog", { name: "新建资产" })
  await dialog.getByLabel("名称").fill("e2e-edit-f4a7")
  await dialog.getByLabel("主机地址").fill("10.44.44.45")
  await dialog.getByRole("button", { name: "保存" }).click()
  await expect(page.getByText("资产已创建")).toBeVisible()

  await page.route(/\/api\/assets\/[^/?]+$/, (route) => {
    if (route.request().method() === "GET") return route.abort()
    return route.continue()
  })
  await page.getByRole("button", { name: "e2e-edit-f4a7 的更多操作" }).click()
  await page.getByRole("menuitem", { name: "编辑" }).click()
  const editor = page.getByRole("dialog", { name: "编辑资产" })
  await expect(editor.getByRole("alert")).toContainText("保存已停用")
  await expect(editor.getByRole("button", { name: "保存" })).toBeDisabled()
  await page.unroute(/\/api\/assets\/[^/?]+$/)
  await editor.getByRole("button", { name: "取消" }).click()

  await page.setViewportSize({ width: 1280, height: 800 })
  await page.getByRole("button", { name: "新建顶级节点" }).click()
  const nodeDialog = page.getByRole("dialog", { name: "新建节点" })
  await nodeDialog.getByLabel("名称").fill("空节点-f4a7")
  await nodeDialog.getByRole("button", { name: "保存" }).click()
  await page.getByRole("button", { name: "空节点-f4a7 0" }).click()
  await expect(page).toHaveURL(/[?&]node=/)
  await expect(page.getByText("没有符合条件的资产")).toBeVisible()
  await expect(page.getByText("还没有资产，点击右上角新建")).toHaveCount(0)
  await page.reload()
  await expect(page.getByText("没有符合条件的资产")).toBeVisible()
  await expect(page.getByText("还没有资产，点击右上角新建")).toHaveCount(0)
})

test("密码标签只指向密码框，连点登录只提交一次", async ({ page }) => {
  await page.goto("/login")
  await expect(page.getByLabel("密码", { exact: true })).toHaveCount(1)
  await expect(page.getByRole("button", { name: "显示密码", exact: true })).toBeVisible()
  await page.getByRole("textbox", { name: "用户名" }).fill("admin")
  await page.getByRole("textbox", { name: "密码" }).fill("audit-pass-1")
  let posts = 0
  await page.route("**/api/login", async (route) => {
    if (route.request().method() === "POST") {
      posts += 1
      await new Promise((resolve) => setTimeout(resolve, 400))
    }
    await route.continue()
  })
  await page.locator("form").evaluate((form: HTMLFormElement) => {
    form.requestSubmit()
    form.requestSubmit()
  })
  await expect(page).not.toHaveURL(/\/login|change-password/)
  expect(posts).toBe(1)
})
