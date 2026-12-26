// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package app

import (
	"io/fs"
	"net/http"
	"strings"

	"github.com/labstack/echo/v4"
)

// 前端（web-next）使用浏览器路由（/assets、/sessions/online …），与部分接口路径重名。
// 请求分流规则（在路由与鉴权之前执行）：
//  1. /api/xxx：接口请求，去掉前缀后交给接口路由；
//  2. 浏览器页面跳转（GET/HEAD、接受 text/html、不是 WebSocket、不是静态文件）：统一返回 index.html；
//  3. 其余无前缀请求：按接口处理，兼容使用 API 令牌直接调用旧路径的脚本。
func routeRequest(rootFiles map[string]bool) echo.MiddlewareFunc {
	return func(next echo.HandlerFunc) echo.HandlerFunc {
		return func(c echo.Context) error {
			req := c.Request()
			p := req.URL.Path
			switch {
			case p == "/api" || strings.HasPrefix(p, "/api/"):
				rewritePath(req, strings.TrimPrefix(p, "/api"))
			case isPageNavigation(req) && !strings.HasPrefix(p, "/static/") && !rootFiles[p]:
				rewritePath(req, "/")
			}
			return next(c)
		}
	}
}

func rewritePath(req *http.Request, p string) {
	if p == "" {
		p = "/"
	}
	req.URL.Path = p
	req.URL.RawPath = ""
	req.RequestURI = req.URL.RequestURI()
}

func isPageNavigation(req *http.Request) bool {
	if req.Method != http.MethodGet && req.Method != http.MethodHead {
		return false
	}
	if strings.EqualFold(req.Header.Get("Upgrade"), "websocket") {
		return false
	}
	return strings.Contains(req.Header.Get("Accept"), "text/html")
}

// rootFileSet 构建产物根目录下的文件（favicon.svg 等），这些路径按文件返回而不是 index.html
func rootFileSet(fsys fs.FS) map[string]bool {
	set := map[string]bool{}
	entries, err := fs.ReadDir(fsys, ".")
	if err != nil {
		return set
	}
	for _, e := range entries {
		if !e.IsDir() && e.Name() != "index.html" {
			set["/"+e.Name()] = true
		}
	}
	return set
}

// staticHandler 带内容哈希的构建产物可以长期缓存
func staticHandler(fsys fs.FS) echo.HandlerFunc {
	fileServer := http.FileServer(http.FS(fsys))
	return func(c echo.Context) error {
		if strings.HasPrefix(c.Request().URL.Path, "/static/") {
			c.Response().Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			c.Response().Header().Set("Cache-Control", "public, max-age=3600")
		}
		fileServer.ServeHTTP(c.Response(), c.Request())
		return nil
	}
}

// indexHandler index.html 不缓存，升级后浏览器立即拿到新版本
func indexHandler(fsys fs.FS) echo.HandlerFunc {
	return func(c echo.Context) error {
		data, err := fs.ReadFile(fsys, "index.html")
		if err != nil {
			return c.String(http.StatusNotFound, "前端资源未构建：请先在 web-next 目录执行 npm run build")
		}
		c.Response().Header().Set("Cache-Control", "no-cache")
		return c.HTMLBlob(http.StatusOK, data)
	}
}
