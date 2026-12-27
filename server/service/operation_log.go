// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 Anhui Reallysec Information Technology Ltd. and others, see NOTICE

package service

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"unicode/utf8"

	"next-terminal/server/common/orgctx"
	"next-terminal/server/i18n"
	"next-terminal/server/log"
	"next-terminal/server/model"
	"next-terminal/server/repository"
)

var OperationLogService = &operationLogService{queue: make(chan *model.OperationLog, 1024)}

type operationLogService struct {
	queue chan *model.OperationLog
	once  sync.Once

	actionsOnce sync.Once
	actions     map[string]string // "METHOD path" -> 「资产管理 / 新建」
}

const maxParamsLen = 4000

// sensitiveKeys 参数名包含这些片段（不区分大小写）时值替换为 ******
var sensitiveKeys = []string{"password", "passwd", "passphrase", "privatekey", "private-key", "secret", "token", "totp", "client-key", "licensekey",
	// Webhook 地址里带有机器人令牌
	"webhook-url"}

// Start 启动后台写入：请求处理不等待数据库
func (s *operationLogService) Start() {
	s.once.Do(func() {
		go func() {
			for item := range s.queue {
				if err := repository.OperationLogRepository.Create(orgctx.Background(), item); err != nil {
					log.Error("写入操作日志失败", log.NamedError("err", err))
				}
			}
		}()
	})
}

// Record 排队写入一条操作日志。队列满时同步写入，保证不丢记录。
// item.OrgId 为操作所在组织（docs/MULTI_ORG.md），为空时记在默认组织
func (s *operationLogService) Record(item *model.OperationLog) {
	if item.OrgId == "" {
		item.OrgId = orgctx.DefaultOrgID
	}
	select {
	case s.queue <- item:
	default:
		if err := repository.OperationLogRepository.Create(orgctx.Background(), item); err != nil {
			log.Error("写入操作日志失败", log.NamedError("err", err))
		}
	}
}

// Action 由菜单权限表把路由翻译成操作名称，例如 POST /assets ->「资产管理 / 新建」
func (s *operationLogService) Action(method, path string) string {
	s.actionsOnce.Do(func() {
		names := map[string]*model.Menu{}
		for _, m := range DefaultMenu {
			names[m.ID] = m
		}
		s.actions = map[string]string{}
		for _, m := range DefaultMenu {
			label := m.Name
			if p := names[m.ParentId]; p != nil {
				label = p.Name + " / " + m.Name
			}
			for _, perm := range m.Permissions {
				key := perm.Method + " " + perm.Path
				if _, ok := s.actions[key]; !ok {
					s.actions[key] = label
				}
			}
		}
	})
	// 与「删除」共用一项菜单权限，但不删除记录，不能记成「登录日志 / 删除」
	if path == "/login-logs/:id/logout" {
		return accountActions[method+" "+path]
	}
	if a, ok := s.actions[method+" "+path]; ok {
		return a
	}
	return accountActions[method+" "+path]
}

// accountActions 不在菜单权限表里、但需要记录的操作（个人中心等）
var accountActions = map[string]string{
	"POST /account/change-password": "个人中心 / 修改密码",
	"POST /account/confirm-totp":    "个人中心 / 绑定双因素认证",
	"POST /account/reset-totp":      "个人中心 / 解除双因素认证",
	"POST /account/access-token":    "个人中心 / 生成访问令牌",
	"DELETE /account/access-token":  "个人中心 / 删除访问令牌",
	"POST /worker/commands":         "我的指令 / 新建",
	"PUT /worker/commands/:id":      "我的指令 / 修改",
	"DELETE /worker/commands/:id":   "我的指令 / 删除",
	"POST /account/logout":          "退出登录",
	"POST /login-logs/:id/logout":   "登录日志 / 强制下线",
	"POST /sessions/:id/disconnect": "在线会话 / 断开",
	// 多因素认证方式的变更（参数里的密码、验证码按 sensitiveKeys 规则脱敏）
	"POST /account/phone":                    "个人中心 / 修改手机号",
	"POST /account/webauthn/register/finish": "个人中心 / 登记通行密钥",
	"POST /account/webauthn/:id/delete":      "个人中心 / 删除通行密钥",
	// 工单审批
	"POST /worker/tickets":               "我的工单 / 提交申请",
	"POST /worker/tickets/:id/cancel":    "我的工单 / 撤回",
	"POST /worker/approvals/:id/approve": "工单审批 / 通过",
	"POST /worker/approvals/:id/reject":  "工单审批 / 驳回",
	"POST /account/notifications/read":   "站内通知 / 标记已读",
	"SYSTEM /tickets/:id":                "工单 / 授权到期回收",
}

// sensitiveExact 只在参数名完全相同时脱敏（短信、RADIUS、身份验证器的验证码），避免误伤 encoding 一类参数
var sensitiveExact = map[string]bool{"code": true}

func isSensitive(key string) bool {
	k := strings.ToLower(key)
	if sensitiveExact[k] {
		return true
	}
	for _, s := range sensitiveKeys {
		if strings.Contains(k, s) {
			return true
		}
	}
	return false
}

func maskValue(v interface{}) interface{} {
	switch t := v.(type) {
	case map[string]interface{}:
		for k, val := range t {
			switch {
			case isSensitive(k):
				if s, ok := val.(string); !ok || s != "" {
					t[k] = "******"
				}
			case strings.EqualFold(k, "script"):
				// 剧本脚本只记前 1 KB 与 SHA-256（完整内容在剧本里，脚本里可能写着口令）
				if s, ok := val.(string); ok {
					t[k] = summarizeScript(s)
				}
			case strings.EqualFold(k, "fileContent"):
				// 在线编辑的文件内容只记长度
				if s, ok := val.(string); ok {
					t[k] = "（" + itoa(len(s)) + " 字节）"
				}
			default:
				t[k] = maskValue(val)
			}
		}
		return t
	case []interface{}:
		for i := range t {
			t[i] = maskValue(t[i])
		}
		return t
	}
	return v
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

// MaskParams 写进参数里的占位说明（存的是中文），只匹配整个 JSON 字符串值，不碰用户填的内容
var paramsNote = regexp.MustCompile(`"（\d+ 字节）"|"（文件上传）"|"（无法解析的请求体）"`)

// ParamsText 按系统语言输出参数列（操作日志导出用），网页端由浏览器各自翻译
func ParamsText(s string) string {
	if !i18n.English() {
		return s
	}
	return paramsNote.ReplaceAllStringFunc(s, func(m string) string {
		return `"` + i18n.Msg(m[1:len(m)-1]) + `"`
	})
}

// MaskParams 把请求体（JSON 或表单）与查询参数整理成脱敏后的 JSON 文本，超长截断
func MaskParams(contentType string, body []byte, query url.Values) string {
	out := map[string]interface{}{}
	if len(query) > 0 {
		q := map[string]interface{}{}
		for k, v := range query {
			if k == "X-Auth-Token" {
				continue
			}
			q[k] = strings.Join(v, ",")
		}
		if len(q) > 0 {
			out["query"] = maskValue(q)
		}
	}
	ct := strings.ToLower(contentType)
	switch {
	case len(body) == 0:
	case strings.HasPrefix(ct, "multipart/"):
		out["body"] = "（文件上传）"
	case strings.Contains(ct, "json"):
		var v interface{}
		if err := json.Unmarshal(body, &v); err == nil {
			out["body"] = maskValue(v)
		} else {
			out["body"] = "（无法解析的请求体）"
		}
	case strings.Contains(ct, "x-www-form-urlencoded"):
		if form, err := url.ParseQuery(string(body)); err == nil {
			f := map[string]interface{}{}
			for k, v := range form {
				f[k] = strings.Join(v, ",")
			}
			out["body"] = maskValue(f)
		}
	}
	if len(out) == 0 {
		return ""
	}
	b, _ := json.Marshal(out)
	s := string(b)
	if len(s) > maxParamsLen {
		s = s[:maxParamsLen]
		for !utf8.ValidString(s) {
			s = s[:len(s)-1]
		}
		s += "…"
	}
	return s
}

// summarizeScript 剧本脚本超过 1 KB 时截断，并附上全文的字节数与 SHA-256，便于和剧本内容核对
func summarizeScript(s string) string {
	const keep = 1024
	if len(s) <= keep {
		return s
	}
	cut := keep
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	sum := sha256.Sum256([]byte(s))
	return s[:cut] + "…（" + itoa(len(s)) + " 字节，SHA-256 " + hex.EncodeToString(sum[:]) + "）"
}
