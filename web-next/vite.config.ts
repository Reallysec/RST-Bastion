// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

import path from 'node:path'
import tailwindcss from '@tailwindcss/vite'
import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

// 开发时把接口代理到本地后端（默认 8088），包括 WebSocket 隧道
const backend = process.env.BACKEND_URL ?? 'http://127.0.0.1:8088'
export default defineConfig({
  plugins: [react(), tailwindcss()],
  resolve: {
    alias: { '@': path.resolve(import.meta.dirname, './src') },
  },
  server: {
    proxy: {
      '/api': { target: backend, ws: true, changeOrigin: false },
    },
  },
  build: {
    // 直接输出到后端的嵌入目录（server/resource/build），go build 时打包进二进制
    outDir: '../server/resource/build',
    emptyOutDir: true,
    // 资源放在 /static 下：/assets 是接口路径，且后端对 /static 设置长期缓存
    assetsDir: 'static',
  },
})
